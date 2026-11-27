"""Reconcile ai-stand managed model ACLs through the reviewed Open WebUI ORM.

Input is a root-validated, secret-free identity snapshot on stdin. Planning is
the default; only --apply commits. This module can be imported without Open
WebUI installed so the policy can be tested independently of the application.
"""
from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, replace
import json
import logging
import os
import stat
import sys
import time
from typing import Any
from urllib.parse import urlsplit
import uuid


SUPPORTED_VERSIONS = frozenset({"0.12.3", "0.13.5"})
MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_IDENTITIES = 10000
MAX_MODEL_GROUPS = 128
MAX_MANAGED_MODELS = 129
NATIVE_BACKEND_PATH = "/app/backend"
NATIVE_SECRET_FILE = "/run/secrets/ai-stand-openwebui-secret-key"
MAX_NATIVE_SECRET_BYTES = 8192
PUBLIC_ERRORS = frozenset({
    "broad_read_grant_conflict", "concurrent_acl_change", "concurrent_model_change",
    "configured_issuer_mismatch", "duplicate_identity",
    "duplicate_native_identity", "duplicate_native_model", "duplicate_native_read_grant",
    "identity_issuer_mismatch", "invalid_arguments",
    "invalid_identities", "invalid_identity", "invalid_issuer", "invalid_managed_permission",
    "invalid_model_id", "invalid_model_name", "invalid_model_owner", "invalid_native_user_id",
    "invalid_snapshot_json", "invalid_snapshot", "invalid_subject", "managed_model_ownership_conflict",
    "native_issuer_mismatch", "native_model_owner_unavailable",
    "native_reconcile_failed", "snapshot_too_large", "unsupported_openwebui_version",
    "unsupported_snapshot_version", "invalid_revocation_target",
    "native_secret_file_unavailable", "unexpected_native_secret_file", "invalid_native_secret_file",
    "invalid_model_groups", "invalid_model_group", "duplicate_model_group",
    "group_name_conflict", "group_identity_conflict", "duplicate_native_group",
    "duplicate_native_group_member", "invalid_group_membership", "concurrent_group_change",
    "concurrent_group_membership_change", "legacy_direct_grant_conflict",
    "invalid_managed_models", "invalid_managed_model", "duplicate_managed_model",
    "invalid_managed_model_identity", "invalid_grant_history", "invalid_provider_catalog",
    "invalid_identity_inventory", "unstable_identity_inventory", "unstable_identity_attributes",
    "identity_inventory_too_large", "invalid_identity_pagination", "incomplete_identity_inventory",
    "ambiguous_identity_group", "missing_identity_group", "service_account_unavailable",
    "invalid_model_grant_policy", "invalid_canonical_issuer", "invalid_local_model_inventory",
    "ambiguous_model_group_grant", "ambiguous_model_user_grant",
})

GROUP_ID_NAMESPACE = uuid.UUID("a7e97f65-5b4f-45bf-a70b-34ed75f4b3bc")


class ReconcileError(Exception):
    """A stable public error code; never include source values or exceptions."""


def need(condition: bool, code: str) -> None:
    if not condition:
        raise ReconcileError(code)


def subject(value: Any) -> str:
    need(isinstance(value, str), "invalid_subject")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        raise ReconcileError("invalid_subject") from None
    need(str(parsed) == value, "invalid_subject")
    return value


def opaque_id(value: Any) -> bool:
    return (isinstance(value, str) and 0 < len(value) <= 512 and value != "*"
            and not any(c.isspace() or ord(c) < 32 for c in value))


def group_name(value: Any) -> str:
    need(isinstance(value, str) and 0 < len(value) <= 256 and value.strip() == value
         and not any(ord(c) < 32 for c in value), "invalid_model_group")
    return value


def native_group_id(issuer: str, name: str) -> str:
    """Stable native group ID, scoped to this issuer and exact Authentik name."""
    return str(uuid.uuid5(GROUP_ID_NAMESPACE, f"ai-stand-openwebui:{issuer}:{name}"))


def managed_group_grant_id(issuer: str, model_id: str, group_id: str) -> str:
    """Stable ID proves ownership even if the process crashes after commit."""
    return str(uuid.uuid5(GROUP_ID_NAMESPACE,
                          f"ai-stand-openwebui-grant:{issuer}:{model_id}:{group_id}"))


def bootstrap_native_import_path() -> None:
    """Use the pinned source image layout when launched as a /tmp script.

    Direct Python script execution sets sys.path[0] to /tmp; it does not add
    the working directory. Open WebUI's source-installed package lives in the
    protected /app/backend tree. The path is fixed, never an input selector.
    """
    if not sys.path or sys.path[0] != NATIVE_BACKEND_PATH:
        sys.path.insert(0, NATIVE_BACKEND_PATH)


def bootstrap_native_environment() -> None:
    """Mirror start.sh's mounted key expansion before importing native env.

    docker exec inherits the container definition, not start.sh's exported
    process environment. Read only the existing named Docker Secret; never
    generate a replacement or expose its value to argv, output, or errors.
    """
    if os.environ.get("WEBUI_SECRET_KEY"):
        return
    need(os.environ.get("WEBUI_SECRET_KEY_FILE") == NATIVE_SECRET_FILE,
         "unexpected_native_secret_file")
    need(hasattr(os, "O_NOFOLLOW"), "native_secret_file_unavailable")
    descriptor = None
    try:
        parent = os.lstat("/run/secrets")
        need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022,
             "invalid_native_secret_file")
        descriptor = os.open(NATIVE_SECRET_FILE, os.O_RDONLY | os.O_NOFOLLOW)
        info = os.fstat(descriptor)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
             and 0 < info.st_size <= MAX_NATIVE_SECRET_BYTES, "invalid_native_secret_file")
        raw = bytearray()
        while len(raw) <= MAX_NATIVE_SECRET_BYTES:
            chunk = os.read(descriptor, MAX_NATIVE_SECRET_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        need(0 < len(raw) <= MAX_NATIVE_SECRET_BYTES, "invalid_native_secret_file")
        # Shell command substitution removes trailing LF bytes, not spaces.
        key = bytes(raw).decode("utf-8").rstrip("\n")
        need(bool(key.strip()) and "\x00" not in key, "invalid_native_secret_file")
        os.environ["WEBUI_SECRET_KEY"] = key
    except (OSError, UnicodeError):
        raise ReconcileError("native_secret_file_unavailable") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


@dataclass(frozen=True)
class Snapshot:
    issuer: str
    qwen_id: str
    qwen_name: str
    admitted: frozenset[str]
    owner: str
    groups: tuple["ModelGroup", ...]
    legacy_direct: frozenset[str]
    managed_models: tuple["ManagedModel", ...]
    grant_history: tuple[tuple[str, frozenset[str]], ...]
    group_grant_history: tuple[tuple[str, frozenset[str]], ...]

    @classmethod
    def parse(cls, data: Any, provider_url: str) -> "Snapshot":
        base_keys = {"schemaVersion", "issuer", "qwenModelId", "qwenModelName",
                     "admittedIdentities", "modelOwnerIdentity", "modelGroups",
                     "legacyDirectGrantIdentities"}
        need(isinstance(data, dict), "invalid_snapshot")
        version = data.get("schemaVersion")
        keys = base_keys if version == 2 else base_keys | {"managedModels", "grantHistory"}
        if version == 4:
            keys |= {"groupGrantHistory"}
        need(set(data) == keys, "invalid_snapshot")
        need(type(version) is int and version in {2, 3, 4}, "unsupported_snapshot_version")
        issuer = data["issuer"]
        need(isinstance(issuer, str), "invalid_issuer")
        try:
            url = urlsplit(issuer)
            valid_url = (url.scheme == "https" and bool(url.hostname) and not url.username
                         and not url.password and not url.query and not url.fragment)
        except ValueError:
            valid_url = False
        need(valid_url and not any(c.isspace() for c in issuer), "invalid_issuer")
        discovery = issuer + ("" if issuer.endswith("/") else "/") + ".well-known/openid-configuration"
        need(provider_url == discovery, "configured_issuer_mismatch")
        qwen_id = data["qwenModelId"]
        need(opaque_id(qwen_id), "invalid_model_id")
        qwen_name = data["qwenModelName"]
        need(isinstance(qwen_name, str) and 0 < len(qwen_name) <= 512
             and qwen_name.strip() == qwen_name and not any(ord(c) < 32 for c in qwen_name), "invalid_model_name")

        def identities(key: str) -> frozenset[str]:
            values = data[key]
            need(isinstance(values, list) and len(values) <= MAX_IDENTITIES, "invalid_identities")
            result = set()
            for item in values:
                need(isinstance(item, dict) and set(item) == {"issuer", "subject"}, "invalid_identity")
                need(item["issuer"] == issuer, "identity_issuer_mismatch")
                current = subject(item["subject"])
                need(current not in result, "duplicate_identity")
                result.add(current)
            return frozenset(result)

        admitted = identities("admittedIdentities")
        legacy_direct = identities("legacyDirectGrantIdentities")
        group_data = data["modelGroups"]
        need(isinstance(group_data, list) and len(group_data) <= MAX_MODEL_GROUPS,
             "invalid_model_groups")
        groups = []
        names = set()
        group_subjects = set()
        for item in group_data:
            need(isinstance(item, dict) and set(item) == {"name", "enabled", "identities"},
                 "invalid_model_group")
            group_label = group_name(item["name"])
            need(group_label not in names, "duplicate_model_group")
            names.add(group_label)
            need(type(item["enabled"]) is bool, "invalid_model_group")
            group_identities = item["identities"]
            need(isinstance(group_identities, list) and len(group_identities) <= MAX_IDENTITIES,
                 "invalid_identities")
            subjects = set()
            for identity in group_identities:
                need(isinstance(identity, dict) and set(identity) == {"issuer", "subject"}, "invalid_identity")
                need(identity["issuer"] == issuer, "identity_issuer_mismatch")
                current = subject(identity["subject"])
                need(current not in subjects, "duplicate_identity")
                subjects.add(current)
            need(item["enabled"] or not subjects, "invalid_model_group")
            if item["enabled"]:
                group_subjects.update(subjects)
            groups.append(ModelGroup(group_label, item["enabled"], frozenset(subjects)))
        need(admitted == frozenset(group_subjects), "invalid_model_groups")
        owner = data["modelOwnerIdentity"]
        need(isinstance(owner, dict) and set(owner) == {"issuer", "subject"}, "invalid_model_owner")
        need(owner["issuer"] == issuer, "identity_issuer_mismatch")
        owner_subject = subject(owner["subject"])
        if version == 2:
            active_groups = tuple(item.name for item in groups if item.enabled)
            managed_models = (ManagedModel(qwen_id, qwen_name, active_groups, frozenset()),)
            grant_history = ((qwen_id, legacy_direct),)
        else:
            raw_models = data["managedModels"]
            need(isinstance(raw_models, list) and 1 <= len(raw_models) <= MAX_MANAGED_MODELS,
                 "invalid_managed_models")
            known_groups = {item.name for item in groups}
            models_list = []
            model_ids = set()
            for raw_model in raw_models:
                need(isinstance(raw_model, dict)
                     and set(raw_model) == {"id", "name", "groups", "subjects"},
                     "invalid_managed_model")
                model_id = raw_model["id"]
                model_name = raw_model["name"]
                need(opaque_id(model_id) and "*" not in model_id and ".." not in model_id,
                     "invalid_model_id")
                need(isinstance(model_name, str) and 0 < len(model_name) <= 512
                     and model_name.strip() == model_name
                     and not any(ord(char) < 32 for char in model_name), "invalid_model_name")
                need(model_id not in model_ids, "duplicate_managed_model")
                model_ids.add(model_id)
                raw_groups = raw_model["groups"]
                need(isinstance(raw_groups, list) and len(raw_groups) <= MAX_MODEL_GROUPS,
                     "invalid_model_groups")
                model_groups = tuple(group_name(item) for item in raw_groups)
                need(len(set(model_groups)) == len(model_groups)
                     and set(model_groups) <= known_groups, "invalid_model_groups")
                raw_subjects = raw_model["subjects"]
                need(isinstance(raw_subjects, list) and len(raw_subjects) <= MAX_IDENTITIES,
                     "invalid_identities")
                model_subjects = set()
                for identity in raw_subjects:
                    need(isinstance(identity, dict) and set(identity) == {"issuer", "subject"},
                         "invalid_identity")
                    need(identity["issuer"] == issuer, "identity_issuer_mismatch")
                    current = subject(identity["subject"])
                    need(current not in model_subjects and current in admitted,
                         "invalid_managed_model_identity")
                    model_subjects.add(current)
                models_list.append(ManagedModel(model_id, model_name, model_groups,
                                                frozenset(model_subjects)))
            qwen_models = [item for item in models_list if item.id == qwen_id]
            need(len(qwen_models) == 1 and qwen_models[0].name == qwen_name,
                 "invalid_managed_models")

            raw_history = data["grantHistory"]
            need(isinstance(raw_history, list) and len(raw_history) <= MAX_MANAGED_MODELS,
                 "invalid_grant_history")
            history = []
            history_ids = set()
            for record in raw_history:
                need(isinstance(record, dict) and set(record) == {"modelId", "subjects"},
                     "invalid_grant_history")
                model_id = record["modelId"]
                need(opaque_id(model_id) and "*" not in model_id and ".." not in model_id
                     and model_id not in history_ids, "invalid_grant_history")
                history_ids.add(model_id)
                raw_subjects = record["subjects"]
                need(isinstance(raw_subjects, list) and len(raw_subjects) <= MAX_IDENTITIES,
                     "invalid_grant_history")
                subjects = set()
                for identity in raw_subjects:
                    need(isinstance(identity, dict) and set(identity) == {"issuer", "subject"},
                         "invalid_identity")
                    need(identity["issuer"] == issuer, "identity_issuer_mismatch")
                    current = subject(identity["subject"])
                    need(current not in subjects, "duplicate_identity")
                    subjects.add(current)
                history.append((model_id, frozenset(subjects)))
            need(set(model_ids) <= history_ids, "invalid_grant_history")
            managed_models = tuple(models_list)
            grant_history = tuple(sorted(history))
        if version in {2, 3}:
            # The old reconciler owned group reads only on the Qwen model.
            group_grant_history = ((qwen_id, frozenset(g.name for g in groups)),)
        else:
            records = data["groupGrantHistory"]
            need(isinstance(records, list) and len(records) <= MAX_MANAGED_MODELS,
                 "invalid_grant_history")
            known_groups = {g.name for g in groups}
            model_ids = {item[0] for item in grant_history}
            group_history = {}
            for record in records:
                need(isinstance(record, dict) and set(record) == {"modelId", "groups"}
                     and record["modelId"] in model_ids and record["modelId"] not in group_history
                     and isinstance(record["groups"], list), "invalid_grant_history")
                names = [group_name(name) for name in record["groups"]]
                need(len(names) == len(set(names)) and set(names) <= known_groups,
                     "invalid_grant_history")
                group_history[record["modelId"]] = frozenset(names)
            group_grant_history = tuple(sorted(group_history.items()))
        return cls(issuer, qwen_id, qwen_name, admitted, owner_subject,
                   tuple(groups), legacy_direct, tuple(managed_models), tuple(grant_history),
                   group_grant_history)


@dataclass(frozen=True)
class ModelGroup:
    name: str
    enabled: bool
    subjects: frozenset[str]


@dataclass(frozen=True)
class ManagedModel:
    id: str
    name: str
    groups: tuple[str, ...]
    subjects: frozenset[str]


@dataclass(frozen=True)
class UserState:
    id: str
    role: str
    oauth: Any


@dataclass(frozen=True)
class ModelState:
    id: str
    name: str
    user_id: str | None
    base_model_id: str | None
    is_active: bool
    meta: Any = None


@dataclass(frozen=True)
class GrantState:
    id: str
    resource_type: str
    resource_id: str
    principal_type: str
    principal_id: str
    permission: str


@dataclass(frozen=True)
class GroupState:
    id: str
    name: str
    user_id: str
    parent_group_id: str | None
    permissions: Any


@dataclass(frozen=True)
class GroupMemberState:
    id: str
    group_id: str
    user_id: str


@dataclass(frozen=True)
class ModelChange:
    id: str
    create: bool
    name: str
    active: bool
    owner_id: str


@dataclass(frozen=True)
class GroupChange:
    id: str
    name: str
    owner_id: str


@dataclass(frozen=True)
class MembershipChange:
    group_id: str
    group_name: str
    owner_id: str
    add: tuple[str, ...]
    remove: tuple[str, ...]


@dataclass(frozen=True)
class GrantRemoval:
    id: str
    resource_id: str
    principal_type: str
    principal_id: str


@dataclass(frozen=True)
class Plan:
    models: tuple[ModelChange, ...]
    groups: tuple[GroupChange, ...]
    memberships: tuple[MembershipChange, ...]
    add: tuple[tuple[str, str, str], ...]
    remove: tuple[GrantRemoval, ...]
    registered: int
    awaiting_login: int
    qwen_readers: int
    direct_model_readers: int
    members_added: int
    members_removed: int

    def summary(self, applied: bool = False) -> dict:
        return {"schemaVersion": 1, "mode": "apply" if applied else "plan",
                "changed": bool(self.models or self.groups or self.memberships or self.add or self.remove),
                "modelsCreated": sum(m.create for m in self.models),
                "modelsUpdated": sum(not m.create for m in self.models),
                "readGrantsAdded": len(self.add), "readGrantsRemoved": len(self.remove),
                "registeredIdentities": self.registered,
                "awaitingLoginIdentities": self.awaiting_login,
                "qwenReaders": self.qwen_readers,
                "directModelReadGrants": self.direct_model_readers,
                "managedModelChanges": len(self.models),
                "groupsCreated": len(self.groups),
                "groupMembersAdded": self.members_added,
                "groupMembersRemoved": self.members_removed}


def restrict_plan(value: Plan) -> Plan:
    """Never create or add anything while desired state is untrusted."""
    memberships = tuple(replace(change, add=()) for change in value.memberships if change.remove)
    return replace(value, models=(), groups=(), memberships=memberships, add=(), members_added=0)


def plan(snapshot: Snapshot, users: list[UserState], models: list[ModelState],
         grants: list[GrantState], groups: list[GroupState],
         members: list[GroupMemberState], *, allow_additions: bool = True) -> Plan:
    """Pure policy. All conflicts are checked before any mutation can run."""
    bound: dict[str, str] = {}
    eligible: dict[str, str] = {}
    roles: dict[str, str] = {}
    for user in users:
        need(opaque_id(user.id), "invalid_native_user_id")
        if not isinstance(user.oauth, dict) or "oidc" not in user.oauth:
            continue
        oidc = user.oauth["oidc"]
        if not isinstance(oidc, dict):
            continue
        try:
            current = subject(oidc.get("sub"))
        except ReconcileError:
            # Legacy/bootstrap records may contain an email in this field.
            # Such a value can never match a validated Authentik subject and
            # receives no grant. Never use it as a fallback identity.
            continue
        need("iss" not in oidc or oidc["iss"] == snapshot.issuer, "native_issuer_mismatch")
        need(current not in bound, "duplicate_native_identity")
        # Reserve even pending identities so a duplicate cannot silently win.
        bound[current] = user.id
        roles[current] = user.role
        if user.role in {"user", "admin"}:
            eligible[current] = user.id

    need(bool(bound.get(snapshot.owner)) and roles.get(snapshot.owner) == "admin",
         "native_model_owner_unavailable")
    owner_id = bound[snapshot.owner]

    qwen_users = {eligible[s] for s in snapshot.admitted if eligible.get(s)}
    managed_models = {item.id: item for item in snapshot.managed_models}
    grant_history = dict(snapshot.grant_history)
    group_grant_history = dict(snapshot.group_grant_history)
    managed = set(managed_models) | set(grant_history) | {snapshot.qwen_id}
    model_map: dict[str, ModelState] = {}
    for model in models:
        if model.id not in managed:
            continue
        need(model.id not in model_map, "duplicate_native_model")
        need(model.user_id in {None, owner_id} and model.base_model_id is None,
             "managed_model_ownership_conflict")
        model_map[model.id] = model

    changes = []
    marker = {"version": 1, "issuer": snapshot.issuer, "owner": owner_id}
    for model_id, specification in sorted(managed_models.items()):
        current = model_map.get(model_id)
        if current is None:
            changes.append(ModelChange(model_id, True, specification.name, True, owner_id))
        elif (current.is_active is not True or current.user_id != owner_id
              or current.name != specification.name or not isinstance(current.meta, dict)
              or current.meta.get("ai_stand_managed") != marker):
            changes.append(ModelChange(model_id, False, specification.name, True, owner_id))
    # Retired models can retain foreign grants; disable only rows explicitly
    # marked by a successful prior ai-stand transaction and recorded in the
    # protected model/grant history. Never adopt a retired unmarked row.
    for model_id in sorted((set(grant_history) - set(managed_models)) if allow_additions else set()):
        current = model_map.get(model_id)
        if current is None or current.is_active is not True:
            continue
        need(current.user_id == owner_id and isinstance(current.meta, dict)
             and current.meta.get("ai_stand_managed") == marker,
             "managed_model_ownership_conflict")
        changes.append(ModelChange(model_id, False, current.name, False, owner_id))

    managed_groups = {native_group_id(snapshot.issuer, item.name): item for item in snapshot.groups}
    managed_names = {item.name for item in snapshot.groups}
    groups_by_id: dict[str, GroupState] = {}
    groups_by_name: dict[str, GroupState] = {}
    for group in groups:
        if group.id not in managed_groups and group.name not in managed_names:
            continue
        need(group.id not in groups_by_id and group.name not in groups_by_name,
             "duplicate_native_group")
        expected_id = native_group_id(snapshot.issuer, group.name)
        need(group.id == expected_id, "group_name_conflict")
        need(group.name in managed_names, "group_identity_conflict")
        need(group.user_id == owner_id and group.parent_group_id is None,
             "group_identity_conflict")
        need(group.permissions in (None, {}), "group_identity_conflict")
        groups_by_id[group.id] = group
        groups_by_name[group.name] = group

    group_changes = []
    memberships_by_id: dict[str, dict[str, str]] = {group_id: {} for group_id in managed_groups}
    for member in members:
        if member.group_id not in managed_groups:
            continue
        need(member.user_id not in memberships_by_id[member.group_id],
             "duplicate_native_group_member")
        memberships_by_id[member.group_id][member.user_id] = member.id

    membership_changes = []
    for group_id, desired_group in managed_groups.items():
        current_group = groups_by_id.get(group_id)
        if current_group is None and desired_group.enabled:
            group_changes.append(GroupChange(group_id, desired_group.name, owner_id))
        desired_members = ({eligible[s] for s in desired_group.subjects if eligible.get(s)}
                           if desired_group.enabled else set())
        current_members = set(memberships_by_id[group_id])
        need(current_group is not None or not current_members, "invalid_group_membership")
        additions = tuple(sorted(desired_members - current_members))
        removals = tuple(sorted(current_members - desired_members))
        if additions or removals:
            # A member row cannot exist without its group; fail instead of
            # silently creating a membership around a conflicting group.
            need(current_group is not None or desired_group.enabled, "invalid_group_membership")
            membership_changes.append(MembershipChange(group_id, desired_group.name, owner_id,
                                                       additions, removals))

    desired: set[tuple[str, str, str]] = set()
    direct_reader_count = 0
    model_group_names = {item.name: group_id for group_id, item in managed_groups.items()}
    for specification in snapshot.managed_models:
        for name in specification.groups:
            group_id = model_group_names.get(name)
            if group_id is not None and managed_groups[group_id].enabled:
                desired.add((specification.id, "group", group_id))
        for identity in specification.subjects:
            user_id = eligible.get(identity)
            if user_id is not None:
                desired.add((specification.id, "user", user_id))
                direct_reader_count += 1
    current_managed: dict[tuple[str, str, str], str] = {}
    remove: list[GrantRemoval] = []
    for grant in grants:
        if grant.resource_type != "model" or grant.resource_id not in managed:
            continue
        need(grant.permission in {"read", "write"}, "invalid_managed_permission")
        need(grant.principal_type in {"user", "group", "anyone"}, "invalid_managed_permission")
        need(grant.principal_type != "anyone" and grant.principal_id != "*",
             "broad_read_grant_conflict")
        if grant.permission != "read":
            continue
        key = (grant.resource_id, grant.principal_type, grant.principal_id)
        if grant.principal_type == "group" and grant.principal_id in managed_groups:
            group = managed_groups[grant.principal_id]
            owned = (group.name in group_grant_history.get(grant.resource_id, ())
                     or grant.id == managed_group_grant_id(snapshot.issuer, grant.resource_id,
                                                          grant.principal_id))
            if not owned:
                # Never adopt an unrelated pre-existing group grant. If it
                # coincides with a desired grant, require explicit resolution.
                need(key not in desired or not allow_additions, "ambiguous_model_group_grant")
                continue
            need(key not in current_managed, "duplicate_native_read_grant")
            current_managed[key] = grant.id
            if key not in desired:
                remove.append(GrantRemoval(grant.id, grant.resource_id, grant.principal_type,
                                           grant.principal_id))
        elif grant.principal_type == "user":
            # Direct grants are reconciled only for identities recorded by the
            # last protected ai-stand snapshot. A third-party grant on the same
            # model remains outside our ownership boundary.
            owned_users = {bound[item] for item in grant_history.get(grant.resource_id, ())
                           if item in bound}
            if grant.principal_id not in owned_users:
                # As with group grants, a matching third-party direct grant
                # must not be adopted into our protected history. Otherwise
                # a subsequent reconcile could remove another owner's grant.
                need(key not in desired or not allow_additions, "ambiguous_model_user_grant")
                continue
            need(key not in current_managed, "duplicate_native_read_grant")
            current_managed[key] = grant.id
            if key not in desired:
                remove.append(GrantRemoval(grant.id, grant.resource_id, grant.principal_type,
                                           grant.principal_id))
    add = sorted(desired - current_managed.keys())
    return Plan(tuple(changes), tuple(group_changes), tuple(membership_changes), tuple(add),
                tuple(sorted(remove, key=lambda item: item.id)), len(qwen_users),
                len(snapshot.admitted) - len(qwen_users), len(qwen_users), direct_reader_count,
                sum(len(change.add) for change in membership_changes),
                sum(len(change.remove) for change in membership_changes))


class NativeStore:
    """Pinned native ORM adapter; one transaction preserves unrelated rows."""

    def __init__(self, revoke_only: bool = False):
        bootstrap_native_import_path()
        bootstrap_native_environment()
        # Official env.VERSION supports both wheel and source-installed images.
        from open_webui.env import VERSION
        need(VERSION in SUPPORTED_VERSIONS, "unsupported_openwebui_version")
        from open_webui.internal.db import AsyncSessionLocal
        from open_webui.models.access_grants import AccessGrant
        from open_webui.models.groups import Group, GroupMember
        from sqlalchemy import select

        self.session_factory = AsyncSessionLocal
        self.Grant, self.select = AccessGrant, select
        self.Group, self.GroupMember = Group, GroupMember
        if revoke_only:
            from open_webui.models.users import User
            self.User = User
            return
        from open_webui.models.models import Model, ModelForm, ModelModel
        from open_webui.models.users import User

        self.Model,self.ModelForm, self.User = Model, ModelForm, User
        self.ModelModel = ModelModel

    async def revoke_managed_reads(self, snapshot: Snapshot) -> dict:
        """Revoke only groups/direct grants recorded as ai-stand-managed.

        Third-party grants on managed models are preserved. Group ID/name/owner
        collisions abort before any mutation.
        """
        managed_groups = {native_group_id(snapshot.issuer, item.name): item for item in snapshot.groups}
        managed_names = {item.name for item in snapshot.groups}
        grant_history = dict(snapshot.grant_history)
        group_grant_history = dict(snapshot.group_grant_history)
        model_ids = set(grant_history) | {item.id for item in snapshot.managed_models} | {snapshot.qwen_id}
        if not managed_groups and not any(grant_history.values()):
            async with self.session_factory() as db:
                remaining = (await db.execute(self.select(self.Grant).where(
                    self.Grant.resource_type == "model", self.Grant.resource_id.in_(list(model_ids)),
                    self.Grant.permission == "read"))).scalars().all()
            return {"schemaVersion": 1, "mode": "revoke", "changed": False,
                    "modelsCreated": 0, "modelsUpdated": 0, "readGrantsAdded": 0,
                    "readGrantsRemoved": 0, "readGrantsRemaining": len(remaining)}
        async with self.session_factory() as db:
            async with db.begin():
                users = (await db.execute(self.select(self.User.id, self.User.role, self.User.oauth))).all()
                native_ids: dict[str, str] = {}
                for user in users:
                    oidc = user.oauth.get("oidc") if isinstance(user.oauth, dict) else None
                    if not isinstance(oidc, dict):
                        continue
                    try:
                        current = subject(oidc.get("sub"))
                    except ReconcileError:
                        continue
                    need("iss" not in oidc or oidc["iss"] == snapshot.issuer, "native_issuer_mismatch")
                    need(current not in native_ids, "duplicate_native_identity")
                    native_ids[current] = user.id
                owners = [user_id for sub, user_id in native_ids.items()
                          if sub == snapshot.owner]
                need(len(owners) == 1, "native_model_owner_unavailable")
                owner_id = owners[0]
                group_rows = []
                if managed_groups:
                    group_rows = (await db.execute(self.select(self.Group).where(
                        self.Group.id.in_(list(managed_groups)) |
                        self.Group.name.in_(list(managed_names))))).scalars().all()
                found_ids = set()
                found_names = set()
                for group in group_rows:
                    need(group.id not in found_ids and group.name not in found_names,
                         "duplicate_native_group")
                    found_ids.add(group.id)
                    found_names.add(group.name)
                    need(group.name in managed_names and group.id == native_group_id(snapshot.issuer, group.name),
                         "group_name_conflict")
                    need(group.id in managed_groups and group.user_id == owner_id
                         and group.parent_group_id is None and group.permissions in (None, {}),
                         "group_identity_conflict")
                group_ids = set(managed_groups)
                grants = (await db.execute(self.select(self.Grant).where(
                    self.Grant.resource_type == "model", self.Grant.resource_id.in_(list(model_ids)),
                    self.Grant.permission == "read"))).scalars().all()
                owned_user_ids = {model_id: {native_ids[s] for s in subjects if s in native_ids}
                                  for model_id, subjects in grant_history.items()}
                rows = [row for row in grants if
                        (row.principal_type == "group" and row.principal_id in group_ids
                         and (managed_groups[row.principal_id].name in group_grant_history.get(row.resource_id, ())
                              or row.id == managed_group_grant_id(snapshot.issuer, row.resource_id,
                                                                  row.principal_id)))
                        or (row.principal_type == "user"
                            and row.principal_id in owned_user_ids.get(row.resource_id, set()))]
                for row in rows:
                    need(row.resource_type == "model" and row.resource_id in model_ids
                         and row.permission == "read",
                         "invalid_revocation_target")
                    await db.delete(row)
                await db.flush()
        return {"schemaVersion": 1, "mode": "revoke", "changed": bool(rows),
                "modelsCreated": 0, "modelsUpdated": 0, "readGrantsAdded": 0,
                "readGrantsRemoved": len(rows),
                "readGrantsRemaining": len(grants) - len(rows)}

    async def read(self, db, snapshot: Snapshot):
        users = (await db.execute(self.select(self.User.id, self.User.role, self.User.oauth))).all()
        ids = sorted(set(dict(snapshot.grant_history))
                     | {item.id for item in snapshot.managed_models} | {snapshot.qwen_id})
        models = (await db.execute(self.select(self.Model).where(self.Model.id.in_(ids)))).scalars().all()
        grants = (await db.execute(self.select(self.Grant).where(
            self.Grant.resource_type == "model", self.Grant.resource_id.in_(ids)))).scalars().all()
        group_ids = [native_group_id(snapshot.issuer, item.name) for item in snapshot.groups]
        group_names = [item.name for item in snapshot.groups]
        groups = []
        members = []
        if group_ids:
            groups = (await db.execute(self.select(self.Group).where(
                self.Group.id.in_(group_ids) | self.Group.name.in_(group_names)))).scalars().all()
            members = (await db.execute(self.select(self.GroupMember).where(
                self.GroupMember.group_id.in_(group_ids)))).scalars().all()
        return ([UserState(u.id, u.role, u.oauth) for u in users],
                [ModelState(m.id, m.name, m.user_id, m.base_model_id, m.is_active, m.meta) for m in models],
                [GrantState(g.id, g.resource_type, g.resource_id, g.principal_type,
                            g.principal_id, g.permission) for g in grants],
                [GroupState(g.id, g.name, g.user_id, g.parent_group_id, g.permissions) for g in groups],
                [GroupMemberState(m.id, m.group_id, m.user_id) for m in members])

    async def identity_inventory(self, issuer: str, qwen_id: str) -> dict:
        """Read-only host builder contract; never expose profiles or OAuth data."""
        async with self.session_factory() as db:
            async with db.begin():
                rows = (await db.execute(self.select(self.User.id, self.User.role, self.User.oauth))).all()
                native = {}
                seen = set()
                for row in rows:
                    oidc = row.oauth.get("oidc") if isinstance(row.oauth, dict) else None
                    if not isinstance(oidc, dict):
                        continue
                    try:
                        current = subject(oidc.get("sub"))
                    except ReconcileError:
                        continue
                    need("iss" not in oidc or oidc["iss"] == issuer, "native_issuer_mismatch")
                    need(current not in seen, "duplicate_native_identity")
                    seen.add(current)
                    if row.role == "admin":
                        native[row.id] = current
                models = (await db.execute(self.select(self.Model).where(
                    self.Model.id.in_([qwen_id])))).scalars().all()
                model_count = len((await db.execute(self.select(self.Model.id))).all())
                owners = set()
                for row in models:
                    if row.user_id is not None:
                        need(row.user_id in native, "managed_model_ownership_conflict")
                        owners.add(native[row.user_id])
                await db.rollback()
                return {"schemaVersion": 1, "issuer": issuer, "adminSubjects": sorted(native.values()),
                        "managedOwnerSubjects": sorted(owners), "userCount": len(rows),
                        "modelCount": model_count}

    async def write(self, db, result: Plan, issuer: str) -> set[str]:
        now = int(time.time())
        changed_members = set()
        # Remove denied readers before adding newly admitted readers. A failed
        # operation rolls back the entire transaction.
        for removal in result.remove:
            row = await db.get(self.Grant, removal.id)
            need(row is not None and row.permission == "read"
                 and row.resource_type == "model" and row.resource_id == removal.resource_id
                 and row.principal_type == removal.principal_type
                 and row.principal_id == removal.principal_id, "concurrent_acl_change")
            if row.principal_type == "user":
                changed_members.add(row.principal_id)
            elif row.principal_type == "group":
                members = (await db.execute(self.select(self.GroupMember.user_id).where(
                    self.GroupMember.group_id == row.principal_id))).scalars().all()
                changed_members.update(members)
            await db.delete(row)
        for change in result.models:
            marker = {"version": 1, "issuer": issuer, "owner": change.owner_id}
            if change.create:
                form = self.ModelForm(id=change.id, name=change.name, base_model_id=None,
                                      params={}, meta={"ai_stand_managed": marker}, is_active=change.active)
                row = self.Model(id=form.id, user_id=change.owner_id, base_model_id=None,
                    name=form.name, params={}, meta={"ai_stand_managed": marker}, is_active=form.is_active,
                    created_at=now, updated_at=now)
                self.ModelModel.model_validate(row)
                db.add(row)
            else:
                row = await db.get(self.Model, change.id)
                need(row is not None and row.user_id in {None, change.owner_id} and row.base_model_id is None,
                     "concurrent_model_change")
                if not change.active:
                    need(row.user_id == change.owner_id and isinstance(row.meta, dict)
                         and row.meta.get("ai_stand_managed") == marker, "concurrent_model_change")
                row.meta = {**(row.meta if isinstance(row.meta, dict) else {}), "ai_stand_managed": marker}
                row.user_id = change.owner_id
                row.name = change.name
                row.is_active = change.active
                row.updated_at = now
                self.ModelModel.model_validate(row)
        for change in result.groups:
            # Group data prevents member-driven sharing. No group permission or
            # user role is elevated by this service.
            db.add(self.Group(id=change.id, parent_group_id=None, user_id=change.owner_id,
                name=change.name, description="Managed by ai-stand model access",
                data={"config": {"share": False}}, meta=None, permissions={},
                created_at=now, updated_at=now))
        await db.flush()
        for membership in result.memberships:
            group_row = await db.get(self.Group, membership.group_id)
            need(group_row is not None and group_row.id == membership.group_id
                 and group_row.name == membership.group_name and group_row.user_id == membership.owner_id
                 and group_row.parent_group_id is None and group_row.permissions in (None, {}),
                 "concurrent_group_change")
            for user_id in membership.remove:
                rows = (await db.execute(self.select(self.GroupMember).where(
                    self.GroupMember.group_id == membership.group_id,
                    self.GroupMember.user_id == user_id))).scalars().all()
                need(len(rows) == 1, "concurrent_group_membership_change")
                await db.delete(rows[0])
                changed_members.add(user_id)
            for user_id in membership.add:
                existing = (await db.execute(self.select(self.GroupMember).where(
                    self.GroupMember.group_id == membership.group_id,
                    self.GroupMember.user_id == user_id))).scalars().all()
                need(not existing, "concurrent_group_membership_change")
                db.add(self.GroupMember(id=str(uuid.uuid4()), group_id=membership.group_id,
                    user_id=user_id, created_at=now, updated_at=now))
                changed_members.add(user_id)
            group_row.updated_at = now
        for model_id, principal_type, principal_id in result.add:
            if principal_type == "group":
                members = (await db.execute(self.select(self.GroupMember.user_id).where(
                    self.GroupMember.group_id == principal_id))).scalars().all()
                changed_members.update(members)
            else:
                changed_members.add(principal_id)
            existing = (await db.execute(self.select(self.Grant).where(
                self.Grant.resource_type == "model", self.Grant.resource_id == model_id,
                self.Grant.principal_type == principal_type, self.Grant.principal_id == principal_id,
                self.Grant.permission == "read"))).scalars().all()
            need(not existing, "concurrent_acl_change")
            grant_id = (managed_group_grant_id(issuer, model_id, principal_id)
                        if principal_type == "group" else str(uuid.uuid4()))
            db.add(self.Grant(id=grant_id, resource_type="model", resource_id=model_id,
                principal_type=principal_type, principal_id=principal_id, permission="read", created_at=now))
        await db.flush()
        return changed_members

    async def reconcile(self, snapshot: Snapshot, apply: bool = False, restrict_only: bool = False) -> Plan:
        changed_members = set()
        async with self.session_factory() as db:
            async with db.begin():
                state = await self.read(db, snapshot)
                result = plan(snapshot, *state, allow_additions=not restrict_only)
                if restrict_only:
                    result = restrict_plan(result)
                if apply:
                    changed_members = await self.write(db, result, snapshot.issuer)
                else:
                    # A plan must never commit ORM events or incidental writes.
                    await db.rollback()
        if apply and changed_members:
            # Match native GroupTable behavior so active sessions refresh their
            # group-derived access without waiting for reconnect.
            from open_webui.models.groups import refresh_group_sessions
            await refresh_group_sessions(changed_members)
        return result


def read_snapshot(stream, provider_url: str) -> Snapshot:
    raw = stream.read(MAX_INPUT_BYTES + 1)
    need(len(raw) <= MAX_INPUT_BYTES, "snapshot_too_large")
    try:
        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                need(key not in result, "invalid_snapshot_json")
                result[key] = value
            return result
        data = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError):
        raise ReconcileError("invalid_snapshot_json") from None
    return Snapshot.parse(data, provider_url)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="commit the validated plan")
    mode.add_argument("--identity-inventory", action="store_true", help="read-only host builder identity contract")
    mode.add_argument("--revoke-only", action="store_true", help="revoke only ai-stand-managed model grants")
    mode.add_argument("--restrict-only", action="store_true", help="only remove access; create no model or grant")
    mode.add_argument("--plan-restrict-only", action="store_true", help="plan only access removals")
    parser.add_argument("--issuer", help="expected issuer, identity inventory mode only")
    parser.add_argument("--qwen-model-id", help="managed wire ID, identity inventory mode only")
    args = parser.parse_args(argv)
    # Native imports may log configuration/startup text. Only the fixed JSON
    # summary belongs on stdout, and native diagnostics must not expose input.
    logging.disable(logging.CRITICAL)
    try:
        provider = os.environ.get("OPENID_PROVIDER_URL", "")
        if args.identity_inventory:
            # Reuse exact issuer and wire-ID validation of the normal path.
            need(args.issuer is not None and args.qwen_model_id is not None, "invalid_arguments")
            checked = Snapshot.parse({"schemaVersion": 2, "issuer": args.issuer,
                "qwenModelId": args.qwen_model_id, "qwenModelName": "inventory",
                "modelOwnerIdentity": {"issuer": args.issuer, "subject": str(uuid.UUID(int=0))},
                "admittedIdentities": [], "modelGroups": [],
                "legacyDirectGrantIdentities": []}, provider)
            need(args.qwen_model_id is not None, "invalid_arguments")
        elif args.revoke_only:
            need(args.issuer is None and args.qwen_model_id is None, "invalid_arguments")
            snapshot = read_snapshot(sys.stdin.buffer, provider)
        else:
            need(args.issuer is None and args.qwen_model_id is None, "invalid_arguments")
            snapshot = read_snapshot(sys.stdin.buffer, provider)
        from contextlib import redirect_stdout, redirect_stderr
        with open(os.devnull, "w", encoding="utf-8") as quiet:
            with redirect_stdout(quiet), redirect_stderr(quiet):
                store = NativeStore(revoke_only=args.revoke_only)
                if args.revoke_only:
                    output = asyncio.run(store.revoke_managed_reads(snapshot))
                elif args.identity_inventory:
                    output = asyncio.run(store.identity_inventory(checked.issuer, checked.qwen_id))
                else:
                    applying = args.apply or args.restrict_only
                    output = asyncio.run(store.reconcile(snapshot, applying,
                        args.restrict_only or args.plan_restrict_only)).summary(applying)
        print(json.dumps(output, separators=(",", ":")))
        return 0
    except ReconcileError as error:
        code = str(error) if str(error) in PUBLIC_ERRORS else "native_reconcile_failed"
        print(json.dumps({"schemaVersion": 1, "error": code}, separators=(",", ":")))
        return 2
    except (Exception, SystemExit):
        print('{"schemaVersion":1,"error":"native_reconcile_failed"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
