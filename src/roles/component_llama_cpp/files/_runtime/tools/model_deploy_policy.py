#!/usr/bin/env python3
"""Read-only policy checks for deploying structure while preserving live models."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
from pathlib import Path
from typing import Any


SHA256 = re.compile(r"[a-f0-9]{64}\Z")
CONTEXT_KEYS = {
    "MODEL_FINGERPRINT",
    "CHAT_CONTEXT_LENGTH",
    "EMBEDDING_CONTEXT_LENGTH",
    "CHAT_IMAGE_ID",
    "EMBEDDING_IMAGE_ID",
    "OPENCLAW_MAX_TOKENS",
}


class PolicyError(ValueError):
    pass


def _check_protected_file(path: Path, *, enforce_permissions: bool) -> None:
    if not path.is_absolute():
        raise PolicyError("protected model state path must be absolute")
    try:
        if path.resolve(strict=True) != path:
            raise PolicyError("protected model state path contains a symbolic link")
        parent = path.parent.lstat()
        info = path.lstat()
    except OSError as error:
        raise PolicyError(f"protected model state is unavailable: {path.name}") from error
    current = path.parent
    while True:
        try:
            ancestor = current.lstat()
        except OSError as error:
            raise PolicyError("protected model state path is incomplete") from error
        if stat.S_ISLNK(ancestor.st_mode) or not stat.S_ISDIR(ancestor.st_mode):
            raise PolicyError("protected model state path contains an unsafe directory")
        if current.parent == current:
            break
        current = current.parent
    if not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode):
        raise PolicyError("protected model state directory is unsafe")
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise PolicyError("protected model state file is unsafe")
    if enforce_permissions and (parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o700):
        raise PolicyError("protected model state directory must be root-owned mode 0700")
    if enforce_permissions and (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600):
        raise PolicyError("protected model state file must be root-owned mode 0600")


def _read_context(path: Path, *, enforce_permissions: bool) -> dict[str, str]:
    _check_protected_file(path, enforce_permissions=enforce_permissions)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise PolicyError("active model context cannot be read") from error
    values: dict[str, str] = {}
    for line in lines:
        key, separator, value = line.partition("=")
        if not separator or key not in CONTEXT_KEYS or key in values or not value:
            raise PolicyError("active model context has an invalid field set")
        values[key] = value
    if set(values) != CONTEXT_KEYS:
        raise PolicyError("active model context is incomplete")
    if not SHA256.fullmatch(values["MODEL_FINGERPRINT"]):
        raise PolicyError("active model context fingerprint is invalid")
    for key in ("CHAT_IMAGE_ID", "EMBEDDING_IMAGE_ID"):
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", values[key]):
            raise PolicyError("active model image identity is invalid")
    for key in ("CHAT_CONTEXT_LENGTH", "EMBEDDING_CONTEXT_LENGTH", "OPENCLAW_MAX_TOKENS"):
        if not re.fullmatch(r"[1-9][0-9]*", values[key]):
            raise PolicyError("active model context values are invalid")
    if int(values["OPENCLAW_MAX_TOKENS"]) > int(values["CHAT_CONTEXT_LENGTH"]) // 2:
        raise PolicyError("active OpenClaw token ceiling exceeds the verified limit")
    return values


def deployment_mode(
    *,
    context_path: Path,
    migration_path: Path,
    profile_generation: str,
    model_id: str,
    dimensions: int,
    chat_context: int,
    embedding_context: int,
    enforce_permissions: bool = True,
) -> tuple[str, str]:
    """Return (full|preserve, active_generation) after receipt consistency checks."""
    if not SHA256.fullmatch(profile_generation):
        raise PolicyError("installation model fingerprint is invalid")
    if dimensions < 1 or chat_context < 1 or embedding_context < 1:
        raise PolicyError("installation model policy is invalid")
    context = _read_context(context_path, enforce_permissions=enforce_permissions)
    _check_protected_file(migration_path, enforce_permissions=enforce_permissions)
    try:
        migration = json.loads(migration_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PolicyError("model migration receipt cannot be read") from error
    if not isinstance(migration, dict):
        raise PolicyError("model migration receipt has an invalid shape")
    active_generation = context["MODEL_FINGERPRINT"]
    if (
        migration.get("phase") != "complete"
        or migration.get("generation") != active_generation
        or migration.get("model") != model_id
        or type(migration.get("dimensions")) is not int
        or migration["dimensions"] != dimensions
    ):
        raise PolicyError("migration receipt does not attest the active embedding runtime")
    if int(context["CHAT_CONTEXT_LENGTH"]) != chat_context:
        raise PolicyError("active chat context differs from the installation profile")
    if int(context["EMBEDDING_CONTEXT_LENGTH"]) != embedding_context:
        raise PolicyError("active embedding context differs from the installation profile")
    return ("full" if active_generation == profile_generation else "preserve", active_generation)


def service_spec_digest(payload: Any) -> str:
    """Hash only the canonical ServiceSpec from docker service inspect output."""
    if not isinstance(payload, list) or len(payload) != 1 or not isinstance(payload[0], dict):
        raise PolicyError("docker service inspect returned an invalid response")
    spec = payload[0].get("Spec")
    if not isinstance(spec, dict):
        raise PolicyError("docker service response has no ServiceSpec")
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="select a guarded deployment mode from protected receipts")
    plan.add_argument("--context", type=Path, required=True)
    plan.add_argument("--migration", type=Path, required=True)
    plan.add_argument("--profile-generation", required=True)
    plan.add_argument("--model", required=True)
    plan.add_argument("--dimensions", type=int, required=True)
    plan.add_argument("--chat-context", type=int, required=True)
    plan.add_argument("--embedding-context", type=int, required=True)
    digest = commands.add_parser("service-spec-digest", help="hash ServiceSpec JSON from stdin")
    args = parser.parse_args()
    try:
        if args.command == "plan":
            mode, generation = deployment_mode(
                context_path=args.context,
                migration_path=args.migration,
                profile_generation=args.profile_generation,
                model_id=args.model,
                dimensions=args.dimensions,
                chat_context=args.chat_context,
                embedding_context=args.embedding_context,
            )
            print(f"{mode}\t{generation}")
        else:
            print(service_spec_digest(json.load(sys.stdin)))
    except (PolicyError, json.JSONDecodeError) as error:
        print(f"model-deploy-policy: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
