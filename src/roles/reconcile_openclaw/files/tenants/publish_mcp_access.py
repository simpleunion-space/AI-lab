#!/usr/bin/env python3
"""Publish a short-lived MCP membership inventory from Authentik.

OpenClaw publishes the read-only membership intent; Agentgateway owns the
effective authorizer snapshot. A failed/incomplete read never extends intent.
"""
from __future__ import annotations
import argparse, json, os, re, stat, sys, time, urllib.parse
from pathlib import Path
sys.dont_write_bytecode=True
import reconcile as tenant
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_shared"))
from network_intents import write_payload_intent


def inventory(authentik,group_name):
    matches=authentik.list('/core/groups/?name='+urllib.parse.quote(group_name))
    groups=[item for item in matches if item.get('name')==group_name and item.get('pk') is not None]
    if len(groups)!=1:
        raise ValueError('Authentik admission group is missing or ambiguous')
    group_pk=str(groups[0]['pk'])
    path='/core/users/?groups_by_pk='+urllib.parse.quote(group_pk)
    def read_subjects():
        subjects=set()
        for row in authentik.list(path):
            memberships=row.get('groups')
            if (type(row.get('is_active')) is not bool or not isinstance(memberships,list)
                    or group_pk not in {str(item) for item in memberships}):
                raise ValueError('Authentik returned an inconsistent membership')
            if row.get('is_active') is not True:
                continue
            sub=row.get('uuid')
            if not isinstance(sub,str) or not tenant.SUBJECT.fullmatch(sub) or sub.lower() in subjects:
                raise ValueError('Authentik membership contains an invalid or duplicate subject')
            subjects.add(sub.lower())
        if len(subjects)>10000:raise ValueError('Authentik membership exceeds the safe bound')
        return subjects
    first=read_subjects()
    if first!=read_subjects():raise ValueError('Authentik membership changed during publication')
    current=authentik.list('/core/groups/?name='+urllib.parse.quote(group_name))
    exact=[item for item in current if item.get('name')==group_name and item.get('pk') is not None]
    if len(exact)!=1 or str(exact[0]['pk'])!=str(groups[0]['pk']):
        raise ValueError('Authentik admission group changed during publication')
    return sorted(first)


def publish(settings,authentik,now=None):
    start=int(time.time()) if now is None else now
    subjects=inventory(authentik,settings.get('group','ai-users'))
    completed=int(time.time()) if now is None else now
    if completed<start or completed-start>90:
        raise ValueError('Authentik membership read exceeded its freshness window')
    issuer=settings['authentik']['address'].rstrip('/')+'/application/o/agentgateway-mcp/'
    body={'version':1,'generatedAt':start,'expiresAt':start+900,'issuer':issuer,'subjects':subjects}
    manifest=tenant.absolute_path(settings['storage']['manifest'],'storage.manifest')
    write_payload_intent(manifest,'mcp-access',body)
    return {'state':'intent-published','members':len(subjects),'expiresAt':body['expiresAt']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,type=Path)
    args=parser.parse_args()
    if os.geteuid()!=0:raise ValueError('MCP membership publisher requires root')
    settings=tenant.read_config(args.config)
    print(json.dumps(publish(settings,tenant.Authentik(settings)),sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception as error:
        print('MCP membership publication failed: '+type(error).__name__,file=sys.stderr)
        raise SystemExit(1) from None
