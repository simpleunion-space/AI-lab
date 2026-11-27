#!/usr/bin/env python3
"""Validate a leased staged embedding without granting any user access."""
import hashlib
import re
import time

from active_bundle import validate_bundle
from desired import instance_generation, plan
from local_model_ready import canonical


def require_supported_embedding_transition(applied, desired, old_config, new_config, profile):
    """Reject unsupported public-ID/setting changes before starting a runtime.

    The migration contract binds owner indexes and grants to the existing
    public ID. It can replace the immutable artifact under that ID, but it
    does not yet migrate the public ID, permissions and consumer routes.
    """
    def default(value):
        rows = [item for item in value.get('inference', []) if isinstance(item, dict)
                and item.get('role') == 'embedding' and item.get('default') is True]
        if len(rows) != 1:
            raise ValueError('embedding default is ambiguous')
        return rows[0]
    old, new = default(applied), default(desired)
    if old == new:
        return
    if old.get('id') != new.get('id'):
        raise ValueError('embedding public ID change is not supported')
    if (old.get('artifact'), old.get('sha256')) == (new.get('artifact'), new.get('sha256')):
        raise ValueError('embedding setting change without a new artifact is not supported')
    if ([item for item in applied['inference'] if item['role'] != 'embedding']
            != [item for item in desired['inference'] if item['role'] != 'embedding']):
        raise ValueError('embedding candidate also changes chat')
    # This is the single shared contract used by detection, stage and the
    # candidate validator, before any candidate runtime is started.
    roles = {name: policy.get('role') for name, policy in profile['instances'].items()}
    old_downloads = [item for item in old_config.get('download', []) if roles.get(item.get('instance')) == 'embedding']
    new_downloads = [item for item in new_config.get('download', []) if roles.get(item.get('instance')) == 'embedding']
    old_other = [item for item in old_config.get('download', []) if roles.get(item.get('instance')) != 'embedding']
    new_other = [item for item in new_config.get('download', []) if roles.get(item.get('instance')) != 'embedding']
    old_inference = [item for item in old_config.get('inference', []) if roles.get(item.get('instance')) == 'embedding']
    new_inference = [item for item in new_config.get('inference', []) if roles.get(item.get('instance')) == 'embedding']
    if (old_config.get('reconcile_seconds', 300) != new_config.get('reconcile_seconds', 300)
            or len([item for item in old_downloads if item.get('model') == old['artifact']]) != 1
            or len([item for item in new_downloads if item.get('model') == new['artifact']]) != 1
            or [item for item in old_downloads if item.get('model') != old['artifact']]
               != [item for item in new_downloads if item.get('model') != new['artifact']]
            or old_other != new_other or len(old_inference) != 1 or len(new_inference) != 1
            or {key: value for key, value in old_inference[0].items() if key != 'artifact'}
               != {key: value for key, value in new_inference[0].items() if key != 'artifact'}):
        raise ValueError('embedding candidate changes fields outside the single active embedding artifact')


def validate_candidate(snapshot, active, config, profile, catalog, pins, budgets, now=None, *, allow_expired=False):
    now = int(time.time()) if now is None else now
    fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration", "source", "candidate"}
    if (not isinstance(snapshot, dict) or set(snapshot) != fields or type(snapshot["version"]) is not int or snapshot["version"] != 1
            or type(snapshot["generatedAt"]) is not int or type(snapshot["expiresAt"]) is not int
            or snapshot["generatedAt"] > now + 10 or (not allow_expired and snapshot["expiresAt"] <= now)
            or not 0 < snapshot["expiresAt"] - snapshot["generatedAt"] <= 900):
        raise ValueError("invalid or expired embedding candidate lease")
    applied, ready = validate_bundle(active, profile, catalog, pins, budgets, now)
    if snapshot["expiresAt"] > active["ready"]["expiresAt"]:
        raise ValueError("candidate lease outlives the source readiness lease")
    desired = plan(config, profile["instances"], catalog)
    require_supported_embedding_transition(applied, desired, active['applied'], config, profile)
    if (snapshot["activeGeneration"] != applied["generation"]
            or snapshot["desiredGeneration"] != desired["generation"]):
        raise ValueError("embedding candidate belongs to another configuration")
    old = [item for item in applied["inference"] if item["role"] == "embedding"]
    new = [item for item in desired["inference"] if item["role"] == "embedding"]
    if len(old) != 1 or len(new) != 1 or old[0]["instance"] != new[0]["instance"] or old[0] == new[0]:
        raise ValueError("embedding candidate is not a single replacement")
    model_fields = {"modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema",
                    "generation", "routeService", "serviceId", "taskId"}
    source, candidate = snapshot["source"], snapshot["candidate"]
    if (not isinstance(source, dict) or set(source) != model_fields or not isinstance(candidate, dict)
            or set(candidate) != model_fields | {"temporaryModelId"}):
        raise ValueError("invalid embedding candidate binding")
    for row, model in ((source, old[0]), (candidate, new[0])):
        value = {key: row[key] for key in ("modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema")}
        if (row["modelId"] != model["artifact"] or row["modelSha256"] != model["sha256"]
                or row["runtimeImageId"] != pins["instances"].get(model["instance"])
                or row["memorySchema"] != "openclaw-lancedb-v1" or type(row["dimensions"]) is not int
                or not 0 < row["dimensions"] <= 65536
                or row["generation"] != hashlib.sha256(canonical(value)).hexdigest()
                or not re.fullmatch(r"[a-z0-9]{25}", str(row["serviceId"]))
                or not re.fullmatch(r"[a-z0-9]{25}", str(row["taskId"]))):
            raise ValueError("embedding candidate model binding differs")
    source_ready = [item for item in ready if item["instance"] == old[0]["instance"]]
    if (len(source_ready) != 1 or any(source[key] != source_ready[0][key]
                                       for key in ("routeService", "serviceId", "taskId"))):
        raise ValueError("source embedding task differs from active readiness")
    policy = profile["instances"][new[0]["instance"]]
    generation = instance_generation(new[0], policy, pins["instances"][new[0]["instance"]],
                                     budgets["instances"].get(new[0]["instance"]))
    if (candidate["routeService"] != policy["service"] + "-" + generation[:12]
            or candidate["temporaryModelId"] != "migration/embedding-" + candidate["generation"][:24]
            or candidate["routeService"] == source["routeService"]
            or candidate["serviceId"] == source["serviceId"] or candidate["taskId"] == source["taskId"]):
        raise ValueError("embedding candidate route differs from protected instance")
    return candidate
