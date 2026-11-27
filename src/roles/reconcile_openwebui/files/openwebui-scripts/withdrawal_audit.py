"""Read-only native Open WebUI check for a withdrawn local model.

Run in the exact pinned Open WebUI task, with a JSON request on stdin. Output
contains only a configuration digest and counts, never an API key or headers.
This does not replace the separate negative request to Agentgateway.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import sys

MODEL = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$')


def valid_model(value):
    return (isinstance(value, str) and bool(MODEL.fullmatch(value)) and '..' not in value
            and '//' not in value and '*' not in value)


async def audit(request):
    if (not isinstance(request, dict) or set(request) != {'version', 'role', 'tokenSha256', 'activeModel', 'withdrawn'}
            or type(request.get('version')) is not int or request['version'] != 1
            or request.get('role') != 'chat'
            or not isinstance(request.get('tokenSha256'), str) or not re.fullmatch(r'[a-f0-9]{64}', request['tokenSha256'])
            or not valid_model(request.get('activeModel')) or not isinstance(request.get('withdrawn'), list)
            or not request['withdrawn'] or len(request['withdrawn']) > 64
            or any(not valid_model(item) or not item.startswith('local/') for item in request['withdrawn'])
            or len(set(request['withdrawn'])) != len(request['withdrawn'])
            or request['activeModel'] in request['withdrawn']):
        raise ValueError('invalid Open WebUI withdrawal request')
    from open_webui.env import VERSION
    from open_webui.internal.db import AsyncSessionLocal
    from open_webui.models.models import Model
    from open_webui.routers.openai import get_openai_runtime_config, get_openai_connection
    from sqlalchemy import select
    if VERSION not in {'0.12.3', '0.13.5'}:
        raise ValueError('unsupported Open WebUI version')
    enabled, urls, keys, configs = await get_openai_runtime_config()
    if (enabled is not True or not isinstance(urls, list) or not isinstance(keys, list)
            or len(urls) != len(keys) or not isinstance(configs, dict) or len(urls) > 128):
        raise ValueError('Open WebUI upstream configuration is invalid')
    active = []
    for index, url in enumerate(urls):
        if not isinstance(url, str):
            raise ValueError('Open WebUI upstream URL is invalid')
        current_url, key, config = await get_openai_connection(index)
        if (current_url != url or not isinstance(key, str) or not isinstance(keys[index], str)
                or not hmac.compare_digest(key.encode('utf-8'), keys[index].encode('utf-8'))
                or not isinstance(config, dict) or config != configs.get(str(index), configs.get(url, {}))
                or type(config.get('enable', True)) is not bool):
            raise ValueError('Open WebUI upstream changed during inspection')
        if not config.get('enable', True):
            continue
        active.append((url, key, config))
    if len(active) != 1:
        raise ValueError('Open WebUI has an unexpected active upstream')
    url, key, config = active[0]
    headers = config.get('headers') or {}
    model_ids = config.get('model_ids') or []
    if (url != 'http://agentgateway:4000/v1' or not key
            or not hmac.compare_digest(hashlib.sha256(key.encode('utf-8')).hexdigest(), request['tokenSha256'])
            or config.get('auth_type') not in (None, 'bearer') or config.get('forward_cookies', False) is not False
            or config.get('prefix_id') not in (None, '') or not isinstance(headers, dict)
            or any(not isinstance(name, str) or name.lower() == 'authorization' for name in headers)
            or not isinstance(model_ids, list) or any(not valid_model(value) for value in model_ids)
            or (model_ids and request['activeModel'] not in model_ids)
            or any(value in model_ids for value in request['withdrawn'])):
        raise ValueError('Open WebUI effective upstream does not match the verified Gateway')
    async with AsyncSessionLocal() as db:
        async with db.begin():
            rows = (await db.execute(select(Model.id, Model.is_active).where(
                Model.id.in_(request['withdrawn'])))).all()
            if any(row.is_active is not False for row in rows):
                raise ValueError('withdrawn model remains active in Open WebUI')
            await db.rollback()
    # Hash any extra config fields without serializing their values to stdout.
    fingerprint = hashlib.sha256(json.dumps({'urls': urls, 'configs': configs,
        'keyHashes': [hashlib.sha256(value.encode('utf-8')).hexdigest() for value in keys]},
        sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')).hexdigest()
    return {'version': 1, 'configSha256': fingerprint, 'inactiveRows': len(rows)}


def main():
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise ValueError('Open WebUI withdrawal request is too large')
    result = asyncio.run(audit(json.loads(raw)))
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Vendor exceptions can contain credentials; report a fixed category.
        print('Open WebUI withdrawal proof unavailable', file=sys.stderr)
        sys.exit(1)
