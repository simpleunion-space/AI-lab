"""Read-only verification of managed Gitea keys for the two lab test accounts."""
from __future__ import annotations

import base64
import json
import re
from _shared.common import report, ssh_python

ACCOUNTS = ("test-admin", "test-user")

REMOTE = r"""
import base64,json,re,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
try:
    rows=subprocess.run(["docker","ps","--no-trunc","-q","--filter","label=com.docker.swarm.service.name="+p["service"],"--filter","status=running","--format","{{.ID}}"],check=True,capture_output=True,text=True,timeout=20).stdout.splitlines()
    if len(rows)!=1 or not re.fullmatch(r"[0-9a-f]{64}",rows[0]): raise ValueError()
    inner=r'''import json,os,re,sys,urllib.parse
from pathlib import Path
p=json.load(sys.stdin)
root=Path(os.environ.get("AI_STAND_DIR",""))
if not root.is_absolute(): raise ValueError()
owner=root/"reconciles/gitea"
if not owner.is_dir(): owner=root/"reconciles/gitea-reconcile"
sys.path[:0]=[str(owner),str(root/"reconciles/_shared"),str(root/"reconciles")]
from key_sync import Api,authentik_group_members,gitea_list,read_catalog
from reconcile import installation_gitea_token
auth=Api("Authentik",os.environ["AUTHENTIK_URL"],Path(os.environ["AUTHENTIK_API_TOKEN_FILE"]),header="Authorization",prefix="Bearer ")
token=installation_gitea_token(auth)
git=Api("Gitea",os.environ["GITEA_URL"],Path("/nonexistent"),header="Authorization",prefix="token ",token_reader=lambda:token)
group=p["users_group"]
members=authentik_group_members(auth,group)
member_subjects={str(row.get("uuid"," ")).lower() for row in members if row.get("is_active") is True}
test_accounts={}
for login in p["accounts"]:
    response=auth.request("GET","/api/v3/core/users/?username="+urllib.parse.quote(login,safe="")+"&page=1&page_size=2")
    rows=response.get("results") if isinstance(response,dict) else None
    pagination=response.get("pagination") if isinstance(response,dict) else None
    if not isinstance(rows,list) or len(rows)!=1 or not isinstance(pagination,dict) or pagination.get("count")!=1:
        raise ValueError()
    row=rows[0]
    subject=str(row.get("uuid"," ")).lower()
    if row.get("username")!=login or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",subject):
        raise ValueError()
    test_accounts[login]=subject
users=gitea_list(git,"/api/v1/admin/users")
by_subject={}
for row in users:
    subject=str(row.get("login_name"," ")).lower()
    if subject in test_accounts.values():
        if subject in by_subject: raise ValueError()
        by_subject[subject]=row
root=Path(os.environ.get("GIT_KEY_CATALOG_ROOT","/mnt/storage/ai-stand-data/git-keys"))
result={}
for login,subject in test_accounts.items():
    records=[]
    for source in ("coder","openclaw"):
        path=root/source/(subject+".json")
        if path.exists() or path.is_symlink():
            record=read_catalog(path,expected_source=source)
            if record.get("subject")!=subject or record.get("login","").casefold()!=login.casefold():
                result[login]={"status":"fail","reason":"catalog-account-mismatch"}; break
            records.append((source,record))
    if login in result: continue
    if not records:
        result[login]={"status":"skip","reason":"no-key-intent"}; continue
    if subject not in member_subjects:
        result[login]={"status":"skip","reason":"not-in-ai-users"}; continue
    account=by_subject.get(subject)
    if not isinstance(account,dict) or account.get("active") is not True or account.get("prohibit_login") is True or str(account.get("login","")).casefold()!=login.casefold():
        result[login]={"status":"skip","reason":"account-not-linked"}; continue
    rows=gitea_list(git,"/api/v1/users/"+urllib.parse.quote(login,safe="")+"/keys")
    expected={source for source,record in records if any(isinstance(row.get("key"),str) and " ".join(row["key"].split()[:2])==record["publicKey"] for row in rows)}
    sources={source for source,_ in records}
    result[login]={"status":"pass" if expected==sources else "fail","reason":"keys-registered" if expected==sources else "managed-key-missing"}
print(json.dumps({"accounts":result},sort_keys=True,separators=(",",":")))'''
    completed=subprocess.run(["docker","exec","-i",rows[0],"/usr/bin/python3","-c",inner],input=json.dumps(p),check=True,capture_output=True,text=True,timeout=90)
    value=json.loads(completed.stdout.strip().splitlines()[-1])
    if not isinstance(value,dict) or not isinstance(value.get("accounts"),dict): raise ValueError()
    print(json.dumps(value,separators=(",",":")))
except Exception:
    print(json.dumps({"error":"gitea-key-audit-unavailable"},separators=(",",":")))
"""


def check(profile: dict) -> bool:
    env = profile.get("composeEnvironment", {})
    label = env.get("GIT_KEY_RECONCILE_NODE_LABEL", "ai-stand.gitea")
    nodes = profile.get("nodes", {})
    matches = [node for node in nodes.values()
               if isinstance(node, dict) and node.get("labels", {}).get(label) is True]
    if len(matches) != 1:
        for account in ACCOUNTS:
            print(f"FAIL gitea-reconcile {account} key_audit_node_ambiguous", flush=True)
        return False
    stack = profile.get("stack", "ai-stand")
    payload = json.dumps({
        "service": f"{stack}_gitea-reconcile",
        "accounts": ACCOUNTS,
        "users_group": env.get("AI_STAND_USERS_GROUP", "ai-users"),
    }, separators=(",", ":"))
    success, output = ssh_python(matches[0], REMOTE, payload, timeout=120)
    try:
        value = json.loads(output) if success else {}
        results = value.get("accounts") if isinstance(value, dict) else None
    except ValueError:
        results = None
    if not isinstance(results, dict):
        for account in ACCOUNTS:
            print(f"FAIL gitea-reconcile {account} key_audit_unavailable", flush=True)
        return False
    okay = True
    for account in ACCOUNTS:
        item = results.get(account)
        status = item.get("status") if isinstance(item, dict) else None
        reason = item.get("reason") if isinstance(item, dict) else None
        if status not in {"pass", "fail", "skip"} or not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9-]{1,80}", reason):
            status, reason = "fail", "key_audit_result_invalid"
        passed = True if status == "pass" else (None if status == "skip" else False)
        report("gitea-reconcile", account, "managed_keys", passed, reason)
        okay &= passed is not False
    return okay
