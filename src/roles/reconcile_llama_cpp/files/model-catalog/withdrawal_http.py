#!/usr/bin/env python3
"""Owner-scoped HTTP proof used by a trusted model withdrawal verifier.

This helper alone never issues a retirement acknowledgement. The caller must
run it in an attested job on the exact Agentgateway network, verify task/image
identity, then independently verify Open WebUI, tenant state and worker drain.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

TOKEN = re.compile(r"^ai-oc-model-[A-Za-z0-9_-]{43}$")
MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
TENANT = re.compile(r"^[a-f0-9]{24}$")
FINGERPRINT = re.compile(r"^[a-f0-9]{16}$")
NONCE = re.compile(r"^[a-f0-9]{24}$")
MAX_BODY = 1024 * 1024


def read_request(path):
    if str(path) != '/run/configs/withdrawal-request.json':
        raise ValueError('invalid withdrawal request path')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > MAX_BODY):
            raise ValueError('withdrawal request is not protected')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            value = json.load(stream)
        if not isinstance(value, dict):
            raise ValueError('invalid withdrawal request')
        return value
    finally:
        os.close(descriptor)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def token_from_secret(fingerprint):
    """Read only the one owner's existing Swarm Secret in the probe job."""
    if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
        raise ValueError("invalid owner token fingerprint")
    descriptor = os.open('/run/secrets/tenant-token', os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size > 256):
            raise ValueError("owner token secret is not protected")
        with os.fdopen(descriptor, 'r', encoding='ascii', closefd=False) as stream:
            token = stream.read(257).strip()
    finally:
        os.close(descriptor)
    if not TOKEN.fullmatch(token) or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest()[:16], fingerprint):
        raise ValueError("owner token does not match the protected tenant manifest")
    return token


def service_token_from_secret(fingerprint):
    if not isinstance(fingerprint, str) or not re.fullmatch(r'[a-f0-9]{64}', fingerprint):
        raise ValueError('invalid service token fingerprint')
    descriptor = os.open('/run/secrets/openwebui-token', os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o400 or not 1 <= info.st_size <= 512):
            raise ValueError('service token secret is not protected')
        with os.fdopen(descriptor, 'r', encoding='ascii', closefd=False) as stream:
            token = stream.read(513).strip()
    finally:
        os.close(descriptor)
    if (not token or any(ord(value) < 33 or ord(value) > 126 for value in token)
            or not hmac.compare_digest(hashlib.sha256(token.encode('ascii')).hexdigest(), fingerprint)):
        raise ValueError('service token does not match the Gateway binding')
    return token


def valid_model(value):
    return (isinstance(value, str) and bool(MODEL.fullmatch(value)) and ".." not in value
            and "//" not in value and "*" not in value)


def http(opener, method, url, token, body=None):
    data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(request, timeout=3) as response:
            status = response.status
            content = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as error:
        status = error.code
        # Never read error bodies: upstreams may reflect request data or keys.
        content = b""
    except (OSError, urllib.error.URLError, TimeoutError) as error:
        raise ValueError("model authorization HTTP probe is unavailable") from error
    if len(content) > MAX_BODY:
        raise ValueError("model catalog response exceeds the probe limit")
    return status, content


def probe(origin, token, active_model, withdrawn, opener=None, *, role='chat'):
    # The job must join a dedicated, verified overlay network. Do not accept a
    # user-provided URL, redirects, arbitrary hostnames or the Docker API.
    if origin != "http://agentgateway:4000" or not TOKEN.fullmatch(token):
        raise ValueError("invalid internal Gateway probe destination")
    if (role not in {'chat', 'embedding'} or not valid_model(active_model) or not isinstance(withdrawn, list)
            or not withdrawn or len(withdrawn) > 64
            or any(not valid_model(item) for item in withdrawn)
            or len(set(withdrawn)) != len(withdrawn)
            or active_model in withdrawn):
        raise ValueError("invalid active or withdrawn local model inventory")
    opener = opener or urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    status, content = http(opener, "GET", origin + "/v1/models", token)
    if status != 200:
        raise ValueError("owner positive authorization control failed")
    try:
        body = json.loads(content)
        entries = body["data"]
        if not isinstance(entries, list) or any(not isinstance(item, dict) or not valid_model(item.get("id")) for item in entries):
            raise ValueError
        identifiers = [item["id"] for item in entries]
    except (ValueError, KeyError, TypeError):
        raise ValueError("invalid Gateway model catalog") from None
    if active_model not in identifiers or any(item in identifiers for item in withdrawn):
        raise ValueError("Gateway model catalog did not withdraw the retired model")
    for item in withdrawn:
        encoded = urllib.parse.quote(item, safe="")
        status, _ = http(opener, "GET", origin + "/v1/models/" + encoded, token)
        if status not in (403, 404):
            raise ValueError("withdrawn model metadata remains accessible")
        path = '/v1/chat/completions' if role == 'chat' else '/v1/embeddings'
        body = ({"model": item, "messages": [{"role": "user", "content": "x"}], "max_tokens": 1}
                if role == 'chat' else {'model': item, 'input': 'x'})
        status, _ = http(opener, "POST", origin + path, token, body)
        if status not in (403, 404):
            raise ValueError("withdrawn model completion remains accessible")
    return {"catalog": True, "metadata": True, "completion": True}


def probe_service(origin, token, active_model, withdrawn, opener=None, *, role='chat'):
    """Test the trusted Open WebUI bearer separately from tenant bearers."""
    if (origin != 'http://agentgateway:4000' or role not in {'chat', 'embedding'} or not isinstance(token, str) or not token
            or not valid_model(active_model) or not isinstance(withdrawn, list) or not withdrawn
            or len(withdrawn) > 64 or any(not valid_model(item) for item in withdrawn)
            or len(set(withdrawn)) != len(withdrawn) or active_model in withdrawn):
        raise ValueError('invalid service withdrawal probe inputs')
    opener = opener or urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    status, content = http(opener, 'GET', origin + '/v1/models', token)
    if status != 200:
        raise ValueError('service positive authorization control failed')
    try:
        entries = json.loads(content)['data']
        if not isinstance(entries, list) or any(not isinstance(item, dict) or not valid_model(item.get('id')) for item in entries):
            raise ValueError
        identifiers = [item['id'] for item in entries]
    except (ValueError, KeyError, TypeError):
        raise ValueError('invalid service Gateway model catalog') from None
    if active_model not in identifiers or any(item in identifiers for item in withdrawn):
        raise ValueError('service model catalog did not withdraw the retired model')
    # Agentgateway 1.6 may return 200 with an empty metadata body for an
    # unknown model to a service key; the completion is the decisive check.
    for item in withdrawn:
        path = '/v1/chat/completions' if role == 'chat' else '/v1/embeddings'
        body = ({'model': item, 'messages': [{'role': 'user', 'content': 'x'}], 'max_tokens': 1}
                if role == 'chat' else {'model': item, 'input': 'x'})
        status, _ = http(opener, 'POST', origin + path, token, body)
        if status not in (403, 404):
            raise ValueError('withdrawn model remains accessible to Open WebUI')
    return {'catalog': True, 'completion': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument('--service', action='store_true')
    args = parser.parse_args()
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("withdrawal HTTP probe requires root")
    request = read_request(args.request)
    fields = {"version", "nonce", "fingerprint", "activeModel", "withdrawn", "role"}
    if not args.service:
        fields.add('tenant')
    if (not isinstance(request, dict) or set(request) != fields or type(request.get("version")) is not int
            or request["version"] != 1 or not isinstance(request.get("nonce"), str)
            or not NONCE.fullmatch(request["nonce"]) or not isinstance(request.get("fingerprint"), str)
            or request.get('role') not in {'chat', 'embedding'}
            or (not args.service and (not isinstance(request.get('tenant'), str) or not TENANT.fullmatch(request['tenant'])))):
        raise ValueError("invalid owner withdrawal probe request")
    token = service_token_from_secret(request['fingerprint']) if args.service else token_from_secret(request["fingerprint"])
    result = (probe_service('http://agentgateway:4000', token, request['activeModel'], request['withdrawn'], role=request['role'])
              if args.service else probe('http://agentgateway:4000', token, request['activeModel'], request['withdrawn'], role=request['role']))
    owner = {'service': 'openwebui'} if args.service else {'tenant': request['tenant']}
    print(json.dumps({"version": 1, "nonce": request["nonce"], **owner, 'role': request['role'], "checks": result},
                     sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, UnicodeError):
        print("owner withdrawal HTTP proof unavailable", file=sys.stderr)
        sys.exit(1)
