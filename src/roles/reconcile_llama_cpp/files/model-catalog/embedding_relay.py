#!/usr/bin/env python3
"""Authenticated private transport for leased embedding candidate metadata."""
import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from embedding_candidate import validate_candidate
from local_model_ready import MAX_BYTES, canonical, read_protected_json, validate_ready
from publish_ready import atomic_private_json
from ready_relay import NoRedirect, read_relay_key


def mac(key, domain, nonce, payload=b""):
    if len(key) < 32 or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        raise ValueError("invalid embedding relay authentication")
    return hmac.new(key, b"ai-stand-embedding-" + domain + b"\0" + nonce.encode("ascii") + b"\0" + payload,
                    hashlib.sha256).hexdigest()


def verify_received(snapshot, ready, profile, now=None):
    now = int(time.time()) if now is None else now
    fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration", "source", "candidate"}
    if (not isinstance(snapshot, dict) or set(snapshot) != fields or type(snapshot["version"]) is not int or snapshot["version"] != 1
            or type(snapshot["generatedAt"]) is not int or type(snapshot["expiresAt"]) is not int
            or snapshot["generatedAt"] > now + 10 or snapshot["expiresAt"] <= now
            or not 0 < snapshot["expiresAt"] - snapshot["generatedAt"] <= 900
            or snapshot["expiresAt"] > ready.get("expiresAt", 0)
            or snapshot["activeGeneration"] != ready.get("generation")):
        raise ValueError("invalid relayed embedding lease")
    entries = validate_ready(ready, profile, snapshot["activeGeneration"], now)
    fields = {"modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema", "generation",
              "routeService", "serviceId", "taskId"}
    source, candidate = snapshot["source"], snapshot["candidate"]
    if (not isinstance(source, dict) or set(source) != fields or not isinstance(candidate, dict)
            or set(candidate) != fields | {"temporaryModelId"}):
        raise ValueError("invalid relayed embedding binding")
    for row in (source, candidate):
        data = {key: row[key] for key in ("modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema")}
        if (not isinstance(row["modelId"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", row["modelId"])
                or not re.fullmatch(r"[a-f0-9]{64}", str(row["modelSha256"]))
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(row["runtimeImageId"]))
                or type(row["dimensions"]) is not int or not 0 < row["dimensions"] <= 65536
                or row["memorySchema"] != "openclaw-lancedb-v1"
                or row["generation"] != hashlib.sha256(canonical(data)).hexdigest()
                or not re.fullmatch(r"[a-z0-9]{25}", str(row["serviceId"]))
                or not re.fullmatch(r"[a-z0-9]{25}", str(row["taskId"]))):
            raise ValueError("invalid relayed embedding model")
    matches = [item for item in entries if item["role"] == "embedding"
               and item["serviceId"] == source["serviceId"] and item["taskId"] == source["taskId"]
               and item["routeService"] == source["routeService"] and item["upstreamId"] == source["modelId"]
               and item["imageId"] == source["runtimeImageId"]]
    if len(matches) != 1:
        raise ValueError("relayed embedding source differs from ready inventory")
    base = profile["instances"][matches[0]["instance"]]["service"]
    if (not re.fullmatch(re.escape(base) + r"-[a-f0-9]{12}", str(candidate["routeService"]))
            or candidate["routeService"] == source["routeService"]
            or candidate["serviceId"] == source["serviceId"] or candidate["taskId"] == source["taskId"]
            or candidate["generation"] == source["generation"]
            or candidate["temporaryModelId"] != "migration/embedding-" + candidate["generation"][:24]):
        raise ValueError("invalid relayed embedding candidate route")
    return snapshot


def make_server(host, port, candidate_path, active_path, desired_path, profile_path, pins_path, budgets_path, catalog_path, key):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            return

        def do_GET(self):
            if self.path != "/v1/embedding-candidate":
                self.send_error(404); return
            nonce, supplied = self.headers.get("X-AI-Stand-Nonce", ""), self.headers.get("X-AI-Stand-MAC", "")
            try:
                if not hmac.compare_digest(mac(key, b"request", nonce), supplied):
                    self.send_error(403); return
                candidate, active, desired, profile, pins, budgets = (read_protected_json(path) for path in
                    (candidate_path, active_path, desired_path, profile_path, pins_path, budgets_path))
                catalog = json.loads(catalog_path.read_bytes())
                validate_candidate(candidate, active, desired, profile, catalog, pins, budgets)
                payload = canonical(candidate)
                body = canonical({"version": 1, "nonce": nonce, "payload": candidate,
                                  "signature": mac(key, b"response", nonce, payload)})
                if len(body) > MAX_BYTES:
                    raise ValueError("embedding relay output too large")
            except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
                self.send_error(503); return
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
            self.end_headers(); self.wfile.write(body)
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def fetch(url, key, ready, profile, *, timeout=5):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "http" or not parsed.hostname or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", parsed.hostname)
            or parsed.port is None or not 1024 <= parsed.port <= 65535 or parsed.username or parsed.password
            or parsed.path != "/v1/embedding-candidate" or parsed.query or parsed.fragment):
        raise ValueError("invalid embedding relay URL")
    nonce = secrets.token_hex(32)
    request = urllib.request.Request(url, headers={"X-AI-Stand-Nonce": nonce,
                                                   "X-AI-Stand-MAC": mac(key, b"request", nonce)})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(body) > MAX_BYTES:
                raise ValueError("embedding relay response is invalid")
    except (OSError, urllib.error.URLError) as error:
        raise ValueError("embedding relay unavailable") from error
    envelope = json.loads(body)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "nonce", "payload", "signature"}
            or envelope["version"] != 1 or envelope["nonce"] != nonce
            or not isinstance(envelope["signature"], str)
            or not hmac.compare_digest(envelope["signature"], mac(key, b"response", nonce, canonical(envelope["payload"])) )):
        raise ValueError("embedding relay signature differs")
    return verify_received(envelope["payload"], ready, profile)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "fetch"))
    for name in ("candidate", "active", "desired", "profile", "pins", "budgets", "catalog", "ready", "key", "out"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--url")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8093)
    args = parser.parse_args()
    if not args.key or not args.profile:
        parser.error("key and profile required")
    key = read_relay_key(args.key)
    if args.mode == "serve":
        if not all((args.candidate, args.active, args.desired, args.pins, args.budgets, args.catalog)):
            parser.error("candidate server inputs missing")
        make_server(args.bind, args.port, args.candidate, args.active, args.desired, args.profile,
                    args.pins, args.budgets, args.catalog, key).serve_forever()
    else:
        if not all((args.url, args.ready, args.out)):
            parser.error("candidate receiver inputs missing")
        previous = read_protected_json(args.out) if args.out.exists() else None
        snapshot = fetch(args.url, key, read_protected_json(args.ready), read_protected_json(args.profile))
        if previous and (snapshot["generatedAt"] < previous.get("generatedAt", 0)
                         or (snapshot["generatedAt"] == previous.get("generatedAt") and snapshot != previous)):
            raise ValueError("embedding relay replay")
        atomic_private_json(args.out, snapshot)
        print(json.dumps({"status": "received", "expiresAt": snapshot["expiresAt"]}))


if __name__ == "__main__":
    main()
