"""Read-only checks for reconcile service readiness and its first sync."""
from __future__ import annotations

import base64
import importlib
import json
import re
from _shared.loader import load_check
from _shared.common import report, ssh_python
from _shared.topology import service_hosts, service_name, swarm_name

RECONCILES = {
    "certbot-reconcile": {"kind": "jobs", "jobs": ("certbot",)},
    "nginx-reconcile": {"kind": "nginx"},
    "agentgateway-reconcile": {"kind": "agentgateway", "component": "agentgateway"},
    # The llama worker selects these jobs from protected state at process start
    # and does not expose RECONCILE_JOBS in the Swarm ServiceSpec. Its runtime
    # also does not reliably retain the `started` event in service logs, so
    # keep the ordinary, already-adopted model job set explicit for the
    # first-sync check. Adoption-only operation emits its own smaller set and
    # must be assessed separately rather than reported as an incomplete sync.
    "llama-cpp-reconcile": {
        "kind": "llama-cluster",
        "jobs": (
            "local-model-sync", "local-model-prepare", "local-model-observe",
            "local-model-stage", "local-model-refresh", "local-model-chat-refresh",
            "local-model-chat-promote",
        ),
    },
    "openwebui-reconcile": {"kind": "jobs", "component": "openwebui", "jobs": ("model-access", "tool-servers")},
    "gitea-reconcile": {"kind": "status-ok", "component": "gitea"},
    "coder-reconcile": {"kind": "status-ok", "component": "coder"},
    "openclaw-reconcile": {
        "kind": "jobs",
        "jobs": ("openclaw-cycle", "openclaw-route-refresh", "mcp-membership"),
    },
    "portainer-reconcile": {"kind": "status-ok", "component": "portainer"},
}

REMOTE = r'''
import base64,datetime,json,re,subprocess,sys,time
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
name=p['service']
def run(args,timeout=30):
 return subprocess.run(['docker',*args],capture_output=True,text=True,timeout=timeout,check=True).stdout
try:
 services=json.loads(run(['service','inspect',name]))
 if len(services)!=1: raise ValueError()
 service=services[0]
 mode=service.get('Spec',{}).get('Mode',{})
 global_mode=isinstance(mode,dict) and 'Global' in mode
 expected=set(p.get('expected_nodes',[])) if global_mode else set()
 if global_mode and (not expected or len(expected)!=len(p.get('expected_nodes',[]))): raise ValueError()
 desired=(len(expected) if global_mode else mode.get('Replicated',{}).get('Replicas',1))
 ids=run(['service','ps','--no-trunc','--filter','desired-state=running','--format','{{.ID}}',name]).split()
 if type(desired) is not int or len(ids)!=desired or desired<1: raise ValueError()
 task_rows=json.loads(run(['inspect','--type','task',*ids]))
 running=[row for row in task_rows if row.get('DesiredState')=='running' and (row.get('Status') or {}).get('State')=='running']
 if len(running)!=desired: raise ValueError()
 def task_node(row):
  node_id=row.get('NodeID')
  rows=json.loads(run(['node','inspect',node_id]))
  if len(rows)!=1: raise ValueError()
  host=(rows[0].get('Description') or {}).get('Hostname')
  if not isinstance(host,str) or not host: raise ValueError()
  return host
 task_starts=[]; running_nodes=[]
 for task in running:
  stamp=(task.get('Status') or {}).get('Timestamp')
  task_starts.append(datetime.datetime.fromisoformat(stamp.replace('Z','+00:00')).timestamp())
  running_nodes.append(task_node(task))
 component_services=list(p.get('component_services') or [])
 component_stack=p.get('openclaw_stack')
 if component_stack:
  for label in ('ai-stand.openclaw-tenant','ai-stand.openclaw-sandbox'):
   names=run(['service','ls','--filter','label=com.docker.stack.namespace='+component_stack,
              '--filter','label='+label,'--format','{{.Name}}']).split()
   if not names: raise ValueError()
   component_services.extend(names)
 component_nodes=set()
 for component_service in component_services:
  component_ids=run(['service','ps','--no-trunc','--filter','desired-state=running','--format','{{.ID}}',component_service]).split()
  component_rows=json.loads(run(['inspect','--type','task',*component_ids])) if component_ids else []
  if not component_rows or any(row.get('DesiredState')!='running' or (row.get('Status') or {}).get('State')!='running' for row in component_rows):
   raise ValueError()
  component_nodes.update(map(task_node, component_rows))
 if global_mode and set(running_nodes)!=expected: raise ValueError()
 started=min(task_starts)
 age=max(0,int(time.time()-started))
 events=[]
 for task, task_started, task_host in zip(running,task_starts,running_nodes):
  task_id=task.get('ID')
  if not isinstance(task_id,str) or not re.fullmatch(r'[a-z0-9]{20,64}',task_id): raise ValueError()
  logs=subprocess.run(['docker','service','logs','--timestamps','--raw','--tail','400',task_id],
                      capture_output=True,text=True,timeout=30)
  if logs.returncode: continue
  raw=logs.stdout
  for line in raw.splitlines():
   match=re.match(r'^(\S+)\s+(\{.*\})$',line)
   if not match: continue
   try: when=datetime.datetime.fromisoformat(match.group(1).replace('Z','+00:00')).timestamp(); event=json.loads(match.group(2))
   except (ValueError,json.JSONDecodeError): continue
   if isinstance(event,dict) and when>=task_started-2:
    if not global_mode or event.get('node',task_host)==task_host: events.append((when,event))
 image=service.get('Spec',{}).get('TaskTemplate',{}).get('ContainerSpec',{}).get('Image','')
 env=service.get('Spec',{}).get('TaskTemplate',{}).get('ContainerSpec',{}).get('Env',[])
 jobs_env=next((value.partition('=')[2] for value in env if value.startswith('RECONCILE_JOBS=')),None)
 selected=p.get('jobs')
 if not selected and jobs_env: selected=[item.strip() for item in jobs_env.split(',') if item.strip()]
 if not selected:
  for _,event in events:
   if event.get('event')=='started' and isinstance(event.get('jobs'),list):
    selected=[item for item in event['jobs'] if isinstance(item,str)]
    break
 if global_mode and p.get('owner_node') and p['owner_node'] not in expected: raise ValueError()
 outcome={'service_ready':True,'age_seconds':age,'image':image,'events':events,'jobs':selected,
          'global_mode':global_mode,'expected_nodes':sorted(expected),'running_nodes':sorted(running_nodes),
          'owner_node':p.get('owner_node'),'component_nodes':sorted(component_nodes)}
 print(json.dumps(outcome,separators=(',',':')))
except Exception:
 print(json.dumps({'service_ready':False},separators=(',',':')))
'''

LLAMA_REMOTE = r'''
import base64,datetime,json,re,subprocess,sys,time
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]))
def run(args,timeout=30):
 return subprocess.run(['docker',*args],capture_output=True,text=True,timeout=timeout,check=True).stdout
def inspect_instance(name, expected):
 try:
  services=json.loads(run(['service','inspect',name]))
  if len(services)!=1: raise ValueError()
  service=services[0]; spec=service.get('Spec',{}); mode=spec.get('Mode',{})
  if mode.get('Replicated',{}).get('Replicas')!=1: raise ValueError()
  ids=run(['service','ps','--no-trunc','--filter','desired-state=running','--format','{{.ID}}',name]).split()
  if len(ids)!=1: raise ValueError()
  tasks=json.loads(run(['inspect','--type','task',ids[0]]))
  rows=[row for row in tasks if row.get('DesiredState')=='running' and (row.get('Status') or {}).get('State')=='running']
  if len(rows)!=1: raise ValueError()
  task=rows[0]; nodes=json.loads(run(['node','inspect',task.get('NodeID','')]))
  if len(nodes)!=1: raise ValueError()
  node=(nodes[0].get('Description') or {}).get('Hostname')
  stamp=(task.get('Status') or {}).get('Timestamp')
  started=datetime.datetime.fromisoformat(stamp.replace('Z','+00:00')).timestamp()
  age=max(0,int(time.time()-started))
  container=spec.get('TaskTemplate',{}).get('ContainerSpec',{})
  env={item.partition('=')[0]:item.partition('=')[2] for item in container.get('Env',[]) if isinstance(item,str)}
  role=p['services'][name]['role']
  if (node!=expected or env.get('AI_STAND_NODE')!=p['services'][name]['alias']
      or env.get('AI_STAND_MODEL_ROLE')!=role
      or (role=='observer' and env.get('AI_STAND_MODEL_ADOPTION_ONLY')!='1')):
   raise ValueError()
  raw=run(['service','logs','--timestamps','--raw','--since',str(max(1,age+5))+'s',name],timeout=40)
  events=[]; selected=[]
  for line in raw.splitlines():
   match=re.match(r'^(\S+)\s+(\{.*\})$',line)
   if not match: continue
   try: when=datetime.datetime.fromisoformat(match.group(1).replace('Z','+00:00')).timestamp(); event=json.loads(match.group(2))
   except (ValueError,json.JSONDecodeError): continue
   if isinstance(event,dict) and when>=started-2:
     safe={key:event[key] for key in ('event','job','exit','status') if key in event}
     safe['_timestamp']=int(when)
     events.append((when,safe))
     if event.get('event')=='started' and isinstance(event.get('jobs'),list):
      selected=[item for item in event['jobs'] if isinstance(item,str)]
  if not selected:
   selected=sorted({event.get('job') for _when,event in events
                    if event.get('event') in {'job','job-failed','job-skipped'}
                    and isinstance(event.get('job'),str)})
  return {'service_ready':True,'node':node,'age_seconds':age,'jobs':selected,
          'events':[event for _when,event in events]}
 except Exception:
  return {'service_ready':False,'node':None,'age_seconds':0,'jobs':[],'events':[]}
try:
 results={name:inspect_instance(name,config['node']) for name,config in p['services'].items()}
 print(json.dumps({'service_ready':all(item.get('service_ready') is True for item in results.values()),'instances':results},separators=(',',':')))
except Exception:
 print(json.dumps({'service_ready':False,'instances':{}},separators=(',',':')))
'''


def llama_policies(profile: dict) -> dict:
    owner = profile["owners"]["llama-cpp"]
    policies = {}
    for slot in profile["inference"]["runtimeSlots"].values():
        alias = slot["node"]
        role = "owner" if alias == owner else "observer"
        policies[f"{profile['stack']}_{slot['reconcileService']}"] = {
            "node": swarm_name(profile, alias), "alias": alias, "role": role,
            "jobs": list(RECONCILES["llama-cpp-reconcile"]["jobs"]) if role == "owner" else ["local-model-observe"],
        }
    return policies


def _remote(profile: dict, reconcile: str) -> tuple[bool, dict]:
    manager = profile["nodes"][profile["deploymentNode"]]
    service = f"{profile.get('stack', 'ai-stand')}_{reconcile}"
    payload_value = {"service": service, **RECONCILES[reconcile]}
    remote = REMOTE
    if reconcile == "llama-cpp-reconcile":
        policies = llama_policies(profile)
        if not policies:
            return False, {}
        payload_value = {"services": policies}
        remote = LLAMA_REMOTE
    else:
        expected = [swarm_name(profile, node) for node in service_hosts(profile, reconcile, reconcile)]
        payload_value["expected_nodes"] = expected
    if reconcile == "nginx-reconcile":
        owner_node = swarm_name(profile, profile["owners"]["nginx"])
        payload_value.update({"owner_node": owner_node,
                              "component_services": [profile["ingressRollout"]["service"]]})
    component = RECONCILES[reconcile].get("component")
    if component:
        payload_value["component_services"] = [service_name(profile, component, component)]
    if reconcile == "openclaw-reconcile":
        payload_value["openclaw_stack"] = f"{profile['stack']}-openclaw"
    payload = json.dumps(payload_value)
    success, output = ssh_python(manager, remote, payload, timeout=90)
    try:
        value = json.loads(output) if success else {}
    except ValueError:
        value = {}
    return success, value if isinstance(value, dict) else {}


def check(profile: dict, reconcile: str) -> bool:
    if reconcile not in RECONCILES:
        report("reconcile", "selection", "unknown", False)
        return False
    if reconcile not in profile.get("reconciles", []):
        report("reconcile", reconcile, "disabled", None)
        return True
    success, value = _remote(profile, reconcile)
    kind = RECONCILES[reconcile]["kind"]
    if kind == "llama-cluster":
        instances = value.get("instances", {}) if isinstance(value, dict) else {}
        policies = llama_policies(profile)
        okay = bool(policies)
        for name, policy in policies.items():
            short = policy["alias"]
            item = instances.get(name, {}) if isinstance(instances, dict) else {}
            ready = success and item.get("service_ready") is True
            report("reconcile", reconcile, f"{short}_service_ready", ready,
                   None if ready else "service_or_expected_role_missing")
            placement = ready and item.get("node") == policy["node"]
            report("reconcile", reconcile, f"{short}_node_placement", placement,
                   None if placement else "reconcile_not_colocated_with_llama_runtime")
            if not placement:
                okay = False
                continue
            selected = item.get("jobs")
            selection_ok = isinstance(selected, list) and set(selected) == set(policy["jobs"])
            report("reconcile", reconcile, f"{short}_job_selection", selection_ok,
                   None if selection_ok else "unexpected_reconcile_job_selection")
            okay &= selection_ok
            rows = item.get("events", [])
            if not isinstance(rows, list):
                okay = False
                continue
            for job in policy["jobs"]:
                results = [row for row in rows
                           if row.get("event") in {"job", "job-failed", "job-skipped"}
                           and row.get("job") == job]
                if not results:
                    passed = False
                    report("reconcile", reconcile, f"{short}_{job}_latest_sync", None,
                           "latest_sync_not_completed")
                else:
                    event = max(results, key=lambda row: row.get("_timestamp", 0))
                    passed = event.get("event") == "job" and event.get("exit") == 0
                    report("reconcile", reconcile, f"{short}_{job}_latest_sync", passed,
                           None if passed else "latest_sync_job_failed")
                okay &= passed
        report("reconcile", reconcile, "latest_sync_result", okay,
               None if okay else "one_or_more_node_checks_pending_or_failed")
        return okay
    if not success or value.get("service_ready") is not True:
        report("reconcile", reconcile, "service_ready", False)
        return False
    report("reconcile", reconcile, "service_ready", True)
    if kind != "nginx":
        if reconcile == "certbot-reconcile":
            expected_nodes = [swarm_name(profile, profile["owners"]["certbot"])]
        else:
            expected_nodes = value.get("component_nodes", [])
        running_nodes = value.get("running_nodes", [])
        selected_nodes = [swarm_name(profile, node) for node in service_hosts(profile, reconcile, reconcile)]
        placement = bool(expected_nodes) and set(expected_nodes) == set(running_nodes) == set(selected_nodes)
        reason = "reconcile_not_on_certbot_issuer" if reconcile == "certbot-reconcile" else "reconcile_not_colocated_with_component"
        report("reconcile", reconcile, "node_placement", placement,
               None if placement else reason)
        if not placement:
            return False
    events = value.get("events", [])
    if not isinstance(events, list):
        report("reconcile", reconcile, "latest_sync_result", False)
        return False
    if kind == "nginx":
        expected = set(value.get("expected_nodes", []))
        running = set(value.get("running_nodes", []))
        component_nodes = set(value.get("component_nodes", []))
        placement = (value.get("global_mode") is True and bool(expected) and running == expected == component_nodes)
        report("reconcile", reconcile, "node_placement", placement,
               None if placement else "global_tasks_do_not_match_ingress_nodes")
        if not placement:
            return False
        owner_node = value.get("owner_node")
        okay = True
        for node in sorted(expected):
            owner = node == owner_node
            event_name = "owner-state" if owner else "node-local"
            rows = [(stamp, event) for stamp, event in events
                    if event.get("event") == event_name and event.get("node") == node]
            if not rows:
                report("reconcile", reconcile, f"{node}_latest_sync", None, "latest_sync_not_completed")
                okay = False
                continue
            event = max(rows, key=lambda item: item[0])[1]
            passed = event.get("status") == "ready"
            if owner:
                passed = (passed and event.get("ownerNode") == owner_node
                          and event.get("networks") in {"ready", "route-confirmed"}
                          and event.get("routes") == "ready")
            else:
                passed = passed and event.get("localTask") is True and event.get("config") is True
            report("reconcile", reconcile, f"{node}_latest_sync", passed,
                   None if passed else "owner_or_local_check_not_ready")
            okay &= passed
        report("reconcile", reconcile, "latest_sync_result", okay,
               None if okay else "one_or_more_node_checks_pending_or_failed")
        return okay
    elif kind == "agentgateway":
        rows = [(stamp, event) for stamp, event in events
                if event.get("service") == reconcile and "status" in event]
        if rows:
            event = max(rows, key=lambda item: item[0])[1]
            passed = event.get("status") == "ready"
            report("reconcile", reconcile, "latest_sync_result", passed)
            return passed and load_check("agentgateway").check(profile)
    elif kind == "status-ok":
        rows = [(stamp, event) for stamp, event in events
                if event.get("service") == reconcile and event.get("status") in {"ok", "error"}]
        if rows:
            event = max(rows, key=lambda item: item[0])[1]
            passed = event.get("status") == "ok"
            reason = event.get("reason")
            if not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_-]{1,120}", reason):
                reason = None
            report("reconcile", reconcile, "latest_sync_result", passed,
                   None if passed else (reason or "reconcile_reported_error"))
            if not passed:
                return False
            if reconcile == "gitea-reconcile":
                return importlib.import_module("gitea_keys").check(profile)
            if reconcile == "coder-reconcile":
                key_records = event.get("keyRecords")
                key_records_pass = type(key_records) is int and key_records > 0
                report("reconcile", reconcile, "key_catalog_records", key_records_pass,
                       None if key_records_pass else "no_published_key_records")
                if not key_records_pass:
                    return False
                return importlib.import_module("coder_key_catalog").check(profile)
            return True
    else:
        selected = value.get("jobs")
        if not isinstance(selected, list) or not selected:
            selected = list(RECONCILES[reconcile].get("jobs", ()))
        failed = False
        pending = False
        successful = 0
        for job in selected:
            rows = [(stamp, event) for stamp, event in events
                    if event.get("job") == job and event.get("event") in {"job", "job-failed", "job-skipped"}]
            if not rows:
                pending = True
                report("reconcile", reconcile, f"{job}_latest_sync", None,
                       "latest_sync_not_completed")
                continue
            event = max(rows, key=lambda item: item[0])[1]
            if event.get("event") == "job" and event.get("exit") == 0:
                successful += 1
                report("reconcile", reconcile, f"{job}_latest_sync", True)
            elif event.get("event") == "job-skipped":
                report("reconcile", reconcile, f"{job}_latest_sync_optional_input", None)
            else:
                failed = True
                report("reconcile", reconcile, f"{job}_latest_sync", False)
        if failed:
            return False
        if pending or successful == 0:
            report("reconcile", reconcile, "latest_sync_result_pending", False,
                   "latest_sync_not_completed")
            return False
        if reconcile == "openwebui-reconcile":
            return load_check("openwebui").check(profile, include_chat_catalog=True)
        return True

    if value.get("age_seconds", 0) < 180:
        report("reconcile", reconcile, "latest_sync_result_pending", False,
               "latest_sync_not_completed")
        return False
    report("reconcile", reconcile, "latest_sync_result_missing", False)
    return False
