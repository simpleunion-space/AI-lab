#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "_shared"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime
MODEL_CATALOG = ROOT / "llama-cpp/model-catalog"
sys.path.insert(0, str(MODEL_CATALOG))
from adoption_state import initial_reconcile_allowed, ordinary_reconcile_allowed
from protected_state import ensure_model_state_directory
from publish_ready import atomic_private_json

MODEL_RECONCILE_JOBS = ",".join((
    "local-model-sync", "local-model-prepare", "local-model-observe", "local-model-stage",
    "local-model-refresh", "local-model-chat-refresh", "local-model-chat-promote",
))
ADOPTION_ONLY_JOBS = "local-model-observe,local-model-adoption-refresh"
NODE_OBSERVER_JOBS = ["local-model-observe"]


def selected_job_names(environ: dict[str, str]) -> list[str]:
    role = environ.get("AI_STAND_MODEL_ROLE", "owner")
    if role not in {"owner", "observer"}:
        raise ValueError("AI_STAND_MODEL_ROLE must be owner or observer")
    mode = environ.get("AI_STAND_MODEL_ADOPTION_ONLY", "0")
    if mode not in {"0", "1"}:
        raise ValueError("AI_STAND_MODEL_ADOPTION_ONLY must be 0 or 1")
    if role == "observer":
        if mode != "1" or not environ.get("AI_STAND_NODE", "").strip():
            raise ValueError("observer role requires adoption-only mode and a node identity")
        # The secondary node may collect and publish observations only. It
        # must never fetch attributes, download artifacts, stage/promote a
        # model, or write the authoritative active/desired model catalog.
        return list(NODE_OBSERVER_JOBS)
    if mode == "1":
        return ADOPTION_ONLY_JOBS.split(",")
    storage = environ.get("STORAGE_ROOT", "")
    installation = environ.get("AI_STAND_INSTALLATION", "")
    if ordinary_reconcile_allowed(storage, installation):
        return MODEL_RECONCILE_JOBS.split(",")
    if initial_reconcile_allowed(storage, installation, ROOT.parent):
        state = Path(storage) / "ai-stand-data/models"
        if (state / "active.json").exists():
            # Keep the stage runner until it has finished its atomic publish;
            # confirmation shares its lock and can recover a crash immediately
            # after active.json was written.
            return ["local-model-sync", "local-model-prepare", "local-model-observe", "local-model-stage",
                    "local-model-adoption-refresh", "local-model-adoption-confirm"]
        return ["local-model-sync", "local-model-prepare", "local-model-observe", "local-model-stage"]
    return ADOPTION_ONLY_JOBS.split(",")


def reconcile_environment(environ: dict[str, str]) -> dict[str, str]:
    """Return the worker environment, with a read-only adoption mode if requested.

    Adoption mode can collect node and live-service observations, but it cannot
    download artifacts, stage model services, publish model changes, or retire
    a runtime. It exists to let the separate protected bootstrap process bind
    receipts to already-running models.
    """
    result = dict(environ)
    result["RECONCILE_JOBS"] = ",".join(selected_job_names(result))
    if result.get("AI_STAND_MODEL_ROLE", "owner") == "observer":
        result["RECONCILE_MODEL_READY_RELAY_ENABLED"] = "0"
    else:
        result["RECONCILE_MODEL_READY_RELAY_ENABLED"] = "1"
    return result


def prepare_authentik_reader_settings(environ: dict[str, str]) -> Path:
    """Create the llama reconciler's own protected Authentik reader config."""
    storage = Path(environ.get("STORAGE_ROOT", ""))
    address = environ.get("AUTHENTIK_URL", "")
    token_file = environ.get("LLAMA_CPP_AUTHENTIK_API_TOKEN_FILE", "")
    group = environ.get("AI_STAND_USERS_GROUP", "ai-users")
    if (not storage.is_absolute() or not address.startswith("https://")
            or not token_file.endswith("/llama-cpp-reconsiler-authentik-token")
            or not group or len(group) > 128):
        raise ValueError("llama-cpp Authentik reader environment is invalid")
    state = ensure_model_state_directory(storage)
    settings = {
        "version": 1,
        "authentik": {
            "address": address.rstrip("/"),
            "apiTokenFile": token_file,
            "aiUsersGroup": group,
            "serviceAccount": "ai-stand-llama-cpp-reconsiler",
            "profileAccount": "ai-stand",
        },
        "network": {"caFile": "/etc/ssl/certs/ca-certificates.crt"},
    }
    path = state / "authentik-reader.json"
    atomic_private_json(path, settings)
    return path


def main() -> int:
    source_environ = dict(os.environ)
    try:
        environ = reconcile_environment(source_environ)
        if source_environ.get("AI_STAND_MODEL_ROLE", "owner") == "owner":
            prepare_authentik_reader_settings(environ)
    except ValueError:
        print("llama-cpp reconcile: invalid adoption mode", file=sys.stderr)
        return 2
    if (source_environ.get("AI_STAND_MODEL_ROLE", "owner") == "owner"
            and environ.get("AI_STAND_MODEL_ADOPTION_ONLY", "0") == "0"
            and environ["RECONCILE_JOBS"] == ADOPTION_ONLY_JOBS):
        print("llama-cpp reconcile: ordinary model jobs remain gated until adoption-exit receipt is valid",
              file=sys.stderr, flush=True)
    selector = lambda: selected_job_names(source_environ)
    fail_closed_jobs = (NODE_OBSERVER_JOBS if source_environ.get("AI_STAND_MODEL_ROLE", "owner") == "observer"
                        else ADOPTION_ONLY_JOBS.split(","))
    return runtime.run_reconcile(environ, job_selector=selector,
                                 fail_closed_jobs=fail_closed_jobs)


if __name__ == "__main__":
    raise SystemExit(main())
