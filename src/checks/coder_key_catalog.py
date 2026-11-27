"""Read-only verification of Coder reconcile's owner-bound public-key catalog."""
from __future__ import annotations

import base64
import json
import re
from _shared.common import report, ssh_python


ACCOUNTS = ("test-admin", "test-user")

INNER = r"""
import json,os,re,sys,time,urllib.parse
from pathlib import Path

p=json.load(sys.stdin)
phase="runtime-path"
try:
    root=Path(os.environ.get("AI_STAND_REPO") or os.environ.get("AI_STAND_DIR",""))
    if not root.is_absolute(): raise ValueError()
    # `reconcile` is a generic module name used by several services. Put the
    # Coder owner first so the import below cannot resolve to Gitea's module.
    owner = root/"reconciles/coder"
    peer = root/"reconciles/gitea"
    if not owner.is_dir(): owner = root/"reconciles/coder-reconcile"
    if not peer.is_dir(): peer = root/"reconciles/gitea-reconcile"
    sys.path[:0]=[str(owner),str(peer),str(root/"reconciles/_shared"),str(root/"reconciles")]
    phase="imports"
    from key_sync import Api,KeySyncError,authentik_group_members,parse_public_key,read_catalog
    from credential_state import load as load_credential
    from reconcile import _managed_coder_api
    phase="authentik-api"
    auth=Api("Authentik",os.environ["AUTHENTIK_URL"],Path(os.environ["AUTHENTIK_API_TOKEN_FILE"]),header="Authorization",prefix="Bearer ")
    phase="coder-credential"
    credential_path=Path(os.environ["CODER_API_CREDENTIAL_FILE"])
    credential=load_credential(credential_path)
    if credential["expiresAt"] <= int(time.time()): raise ValueError()
    coder=_managed_coder_api(os.environ["CODER_URL"],credential_path)
    phase="group-membership"
    members=authentik_group_members(auth,p["group"])
    member_subjects={str(row.get("uuid"," ")).lower() for row in members if row.get("is_active") is True}
    phase="test-identities"
    identities={}
    for login in p["accounts"]:
        response=auth.request("GET","/api/v3/core/users/?username="+urllib.parse.quote(login,safe="")+"&page=1&page_size=2")
        rows=response.get("results") if isinstance(response,dict) else None
        pagination=response.get("pagination") if isinstance(response,dict) else None
        if not isinstance(rows,list) or len(rows)!=1 or not isinstance(pagination,dict) or pagination.get("count")!=1:
            raise ValueError()
        row=rows[0]
        subject=str(row.get("uuid"," ")).lower()
        if (row.get("username")!=login or row.get("is_active") is not True
                or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",subject)):
            raise ValueError()
        identities[login]=(subject,row.get("email"))
    catalog_root=Path(os.environ.get("GIT_KEY_CATALOG_ROOT","/mnt/storage/ai-stand-data/git-keys/coder"))
    result={}
    for login,(subject,email) in identities.items():
        in_group=subject in member_subjects
        if login=="test-admin":
            if in_group:
                result[login]={"status":"fail","reason":"unexpected-ai-users-membership"}
            else:
                result[login]={"status":"skip","reason":"not-in-ai-users"}
            continue
        if not in_group:
            result[login]={"status":"fail","reason":"user-not-in-ai-users"}
            continue
        phase="coder-user"
        user=coder.request("GET","/api/v2/users/"+urllib.parse.quote(login,safe=""))
        if (not isinstance(user,dict) or user.get("username")!=login
                or str(user.get("email","" )).casefold()!=str(email or "").casefold()
                or user.get("status") not in {"active","activated"}
                or not isinstance(user.get("id"),str)):
            result[login]={"status":"fail","reason":"coder-user-unavailable"}
            continue
        user_id=user["id"]
        phase="coder-public-key"
        key=coder.request("GET","/api/v2/users/"+urllib.parse.quote(user_id,safe="")+"/gitsshkey")
        if (not isinstance(key,dict) or key.get("user_id")!=user_id
                or not isinstance(key.get("public_key"),str)):
            result[login]={"status":"fail","reason":"coder-public-key-unavailable"}
            continue
        public_key=parse_public_key(key["public_key"])
        phase="key-catalog"
        record=read_catalog(catalog_root/(subject+".json"),expected_source="coder")
        matches=(record.get("subject")==subject and record.get("login")==login
                 and str(record.get("email","" )).casefold()==str(email or "").casefold()
                 and record.get("coderUserId")==user_id and record.get("publicKey")==public_key)
        result[login]={"status":"pass" if matches else "fail",
                       "reason":"catalog-matches-coder" if matches else "catalog-mismatch"}
        phase="complete"
    print(json.dumps({"accounts":result},sort_keys=True,separators=(",",":")))
except Exception:
    print(json.dumps({"error":"coder-key-audit-unavailable","phase":phase},sort_keys=True,separators=(",",":")))
"""

REMOTE = r"""
import base64,json,re,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
try:
    rows=subprocess.run(["docker","ps","--no-trunc","-q","--filter","label=com.docker.swarm.service.name="+p["service"],"--filter","status=running","--format","{{.ID}}"],check=True,capture_output=True,text=True,timeout=20).stdout.splitlines()
    if len(rows)!=1 or not re.fullmatch(r"[0-9a-f]{64}",rows[0]): raise ValueError()
    inner=base64.urlsafe_b64decode(p["inner"]).decode("utf-8")
    payload=json.dumps({"accounts":p["accounts"],"group":p["group"]},separators=(",",":"))
    completed=subprocess.run(["docker","exec","-i",rows[0],"/usr/bin/python3","-c",inner],input=payload,check=True,capture_output=True,text=True,timeout=90)
    value=json.loads(completed.stdout.strip().splitlines()[-1])
    if not isinstance(value,dict): raise ValueError()
    print(json.dumps(value,separators=(",",":")))
except Exception:
    print(json.dumps({"error":"coder-key-audit-unavailable"},separators=(",",":")))
"""


def check(profile: dict) -> bool:
    env = profile.get("composeEnvironment", {})
    label = env.get("CODER_RECONCILE_NODE_LABEL", "ai-stand.coder")
    nodes = profile.get("nodes", {})
    matches = [node for node in nodes.values()
               if isinstance(node, dict) and node.get("labels", {}).get(label) is True]
    if len(matches) != 1:
        for account in ACCOUNTS:
            report("coder-reconcile", account, "published_key", False, "node_ambiguous")
        return False
    stack = profile.get("stack", "ai-stand")
    inner = base64.urlsafe_b64encode(INNER.encode("utf-8")).decode("ascii")
    payload = json.dumps({"service": f"{stack}_coder-reconcile", "accounts": ACCOUNTS,
                          "group": env.get("AI_STAND_USERS_GROUP", "ai-users"), "inner": inner},
                         separators=(",", ":"))
    success, output = ssh_python(matches[0], REMOTE, payload, timeout=120)
    try:
        value = json.loads(output) if success else {}
        results = value.get("accounts") if isinstance(value, dict) else None
    except ValueError:
        value = {}
        results = None
    if not isinstance(results, dict):
        phase = value.get("phase") if isinstance(value, dict) else None
        safe_phases = {"runtime-path", "imports", "authentik-api", "coder-credential",
                       "group-membership", "test-identities", "coder-user",
                       "coder-public-key", "key-catalog", "complete"}
        reason = f"audit-{phase}" if value.get("error") == "coder-key-audit-unavailable" and phase in safe_phases else "key-audit-unavailable"
        for account in ACCOUNTS:
            report("coder-reconcile", account, "published_key", False, reason)
        return False
    okay = True
    for account in ACCOUNTS:
        item = results.get(account)
        status = item.get("status") if isinstance(item, dict) else None
        reason = item.get("reason") if isinstance(item, dict) else None
        if (status not in {"pass", "fail", "skip"} or not isinstance(reason, str)
                or not re.fullmatch(r"[a-z0-9-]{1,80}", reason)):
            status, reason = "fail", "key_audit_result_invalid"
        passed = True if status == "pass" else (None if status == "skip" else False)
        report("coder-reconcile", account, "published_key", passed, reason)
        okay &= passed is not False
    return okay
