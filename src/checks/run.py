#!/usr/bin/env python3
"""Run repeatable availability or authenticated checks for an installation."""
import argparse
import importlib
import json
from pathlib import Path
import re
import sys

from _shared.loader import load_check

ROOT = Path(__file__).resolve().parents[1]
MCP_COMPONENTS = ('jira-mcp', 'confluence-mcp', 'imap-mcp', 'webdav-mcp', 'exchange-mcp')
ALL_COMPONENTS = ('docker-swarm', 'firewall', 'nginx', 'certbot', 'authentik', 'portainer',
                  'llama-cpp', 'agentgateway', *MCP_COMPONENTS, 'openwebui', 'gitea', 'coder', 'openclaw')
INFRASTRUCTURE = {'docker-swarm', 'firewall'}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--installation', required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--component')
    choice.add_argument('--reconcile')
    choice.add_argument('--all', action='store_true')
    parser.add_argument('--auth', action='store_true', help='exercise separate test-admin/test-user SSO sessions')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,100}', args.installation):
        parser.error('invalid installation')
    profile = json.loads((ROOT / "deployment.json").read_text(encoding='utf-8'))
    if profile.get('installation') != args.installation:
        parser.error('installation profile does not match')
    selected = ALL_COMPONENTS if args.all else [args.component]
    selected = ['docker-swarm' if name == 'host' else name for name in selected]
    if selected == ['mcp']:
        selected = MCP_COMPONENTS
    if args.auth:
        if args.reconcile:
            parser.error('--auth applies only to component checks')
        return 0 if importlib.import_module('sso').run(profile, ['host' if name == 'docker-swarm' else name for name in selected]) else 1
    if args.reconcile:
        component = args.reconcile.removesuffix('-reconcile') if args.reconcile.endswith('-reconcile') else args.reconcile
        if component not in ALL_COMPONENTS or component + '-reconcile' not in profile.get('reconciles', []):
            parser.error('unknown or disabled reconcile')
        return 0 if load_check(component, 'reconcile').check(profile) else 1
    failed = False
    for name in selected:
        if name not in ALL_COMPONENTS:
            print(f'FAIL {name} unknown component', flush=True)
            failed = True
            continue
        if name not in INFRASTRUCTURE and name not in profile.get('components', []):
            print(f'SKIP {name} component disabled', flush=True)
            continue
        failed |= not load_check(name).check(profile)
        if name in INFRASTRUCTURE or name in {'certbot', 'nginx', 'llama-cpp'}:
            for account in ('test-admin', 'test-user'):
                print(f'SKIP {name} {account} no_user_login', flush=True)
        else:
            failed |= not importlib.import_module('sso').run(profile, [name])
    return int(failed)


if __name__ == '__main__':
    sys.exit(main())
