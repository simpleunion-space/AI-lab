#!/usr/bin/env python3
"""Fail-closed embedding transition kernel and durable journal.

This module has no CLI, Docker, network, credentials, controller integration,
or production adapter. It specifies and tests the order of a full transition
over injected operations, and provides a root-owned compare-and-swap journal
with restart recovery. Nothing in the current deployment calls it. A live
adapter must still implement the operations and connect them to the existing
controller before any production migration can run.

The old generation and all backups are retained. The coordinator never
deletes source data. If any operation after quiescence fails, it closes the
transition again, restores and verifies the source generation, then reopens
source routes. If recovery cannot be proved, it does not reopen a route.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, is_dataclass
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Protocol


_GENERATION = re.compile(r"[a-f0-9]{64}\Z")
_OWNER = re.compile(r"[a-f0-9]{24}\Z")
_SHA256 = _GENERATION
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}\Z")


class TransitionRejected(RuntimeError):
    """Preflight failed before any mutating operation began."""

    def __init__(self, phase: str, error_type: str):
        self.phase = phase
        self.error_type = error_type
        super().__init__(f"embedding transition rejected during {phase} ({error_type})")


class TransitionRolledBack(RuntimeError):
    """A transition step failed and source recovery was fully verified."""

    def __init__(self, phase: str, error_type: str, history: tuple[str, ...]):
        self.phase = phase
        self.error_type = error_type
        self.history = history
        super().__init__(f"embedding transition failed during {phase}; source generation restored")


class RollbackIncomplete(RuntimeError):
    """Source recovery could not be proved; no route is intentionally reopened."""

    def __init__(self, phase: str, error_type: str, rollback_phase: str,
                 rollback_error_type: str, route_state: str, history: tuple[str, ...]):
        self.phase = phase
        self.error_type = error_type
        self.rollback_phase = rollback_phase
        self.rollback_error_type = rollback_error_type
        self.route_state = route_state
        self.history = history
        super().__init__(
            f"embedding transition failed during {phase}; rollback incomplete during {rollback_phase} "
            f"({rollback_error_type}); route state {route_state}"
        )


class JournalConflict(RuntimeError):
    """The journal changed since the caller's expected revision/phase."""


class JournalError(RuntimeError):
    """The journal is unsafe, corrupt, or cannot be durably updated."""


@dataclass(frozen=True)
class TransitionPlan:
    transaction_id: str
    source_generation: str
    target_generation: str
    source_model: str
    target_model: str
    source_dimensions: int
    target_dimensions: int
    owner_ids: tuple[str, ...]


@dataclass(frozen=True)
class ActiveSnapshot:
    generation: str
    model: str
    dimensions: int
    owner_ids: tuple[str, ...]


@dataclass(frozen=True)
class QuiesceReceipt:
    source_generation: str
    owner_ids: tuple[str, ...]
    closed_route_owner_ids: tuple[str, ...]
    stopped_gateway_owner_ids: tuple[str, ...]
    openwebui_stopped: bool
    writes_stopped: bool
    openwebui_service_id: str | None = None
    openwebui_task_id: str | None = None
    openwebui_node_id: str | None = None
    openwebui_image: str | None = None
    openwebui_service_spec_sha256: str | None = None


@dataclass(frozen=True)
class BackupReceipt:
    source_generation: str
    owner_ids: tuple[str, ...]
    openwebui_archive_sha256: str
    webui_database_sha256: str
    chroma_inventory_sha256: str | None
    chroma_collections: int | None
    chroma_records: int | None
    lancedb_inventory_sha256_by_owner: tuple[tuple[str, str], ...]
    # Optional: the owner-bound file backup does not open LanceDB. The
    # migration job later binds this tree hash to its source/candidate row
    # and metadata inventories. Never fill this with an assumed zero.
    lancedb_records_by_owner: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class CandidateReceipt:
    source_generation: str
    target_generation: str
    target_model: str
    target_dimensions: int
    owner_ids: tuple[str, ...]
    lancedb_source_inventory_sha256_by_owner: tuple[tuple[str, str], ...]
    lancedb_source_metadata_sha256_by_owner: tuple[tuple[str, str], ...]
    lancedb_candidate_metadata_sha256_by_owner: tuple[tuple[str, str], ...]
    lancedb_records_by_owner: tuple[tuple[str, int], ...]
    chroma_source_inventory_sha256: str
    chroma_candidate_inventory_sha256: str
    chroma_collections: int
    chroma_records: int
    chroma_dimensions: int
    # When source counts are unavailable until private archive inventory,
    # this binds the reindex result to the exact Open WebUI backup archive.
    chroma_backup_archive_sha256: str | None = None


@dataclass(frozen=True)
class CandidateVerification:
    source_generation: str
    target_generation: str
    target_model: str
    target_dimensions: int
    owner_ids: tuple[str, ...]
    lancedb_dimensions_verified: bool
    lancedb_rows_and_metadata_verified: bool
    chroma_dimensions_verified: bool
    chroma_ids_texts_and_metadata_verified: bool
    inference_verified: bool
    candidate_isolated_from_users: bool
    sources_unchanged: bool


@dataclass(frozen=True)
class ConsumerVerification:
    generation: str
    model: str
    dimensions: int
    owner_ids: tuple[str, ...]
    gateways_ready: bool
    openwebui_ready: bool
    authenticated_embedding_inference: bool
    permissions_current: bool
    consumer_configs_match: bool


@dataclass(frozen=True)
class RouteVerification:
    generation: str
    owner_ids: tuple[str, ...]
    owner_routes_match: bool
    openwebui_route_matches: bool
    no_stale_target_routes: bool


class TransitionOperations(Protocol):
    """Production adapter contract; tests provide an in-memory implementation.

    Implementations must re-read policy and immutable service/task identity at
    each boundary through ``revalidate``. ``quiesce`` must close routes and
    stop all writers before returning. ``backup`` must read back and verify its
    copies. ``build_`` and ``verify_candidates`` must use the pinned target
    embedding model. Switching must keep candidate routes private until
    ``reopen_target_routes``. Source restoration must retain every backup and
    must not reopen routes itself. The optional ``DurableJournal`` records
    phase boundaries, but a production controller adapter still needs to
    supply a protected journal path and invoke restart recovery before
    starting another transition.
    """

    def inspect_active(self, plan: TransitionPlan) -> ActiveSnapshot: ...
    def revalidate(self, plan: TransitionPlan, snapshot: ActiveSnapshot, boundary: str) -> None: ...
    def quiesce(self, plan: TransitionPlan) -> QuiesceReceipt: ...
    def backup(self, plan: TransitionPlan, quiesce: QuiesceReceipt) -> BackupReceipt: ...
    def build_candidates(self, plan: TransitionPlan, backup: BackupReceipt) -> CandidateReceipt: ...
    def verify_candidates(self, plan: TransitionPlan, backup: BackupReceipt,
                          candidate: CandidateReceipt) -> CandidateVerification: ...
    def switch_consumers(self, plan: TransitionPlan, backup: BackupReceipt,
                         candidate: CandidateReceipt) -> None: ...
    def verify_consumers(self, plan: TransitionPlan,
                         candidate: CandidateReceipt) -> ConsumerVerification: ...
    def commit_active(self, plan: TransitionPlan, candidate: CandidateReceipt) -> None: ...
    def reopen_target_routes(self, plan: TransitionPlan, candidate: CandidateReceipt) -> None: ...
    def verify_target_routes(self, plan: TransitionPlan,
                             candidate: CandidateReceipt) -> RouteVerification: ...
    def restore_source(self, plan: TransitionPlan, snapshot: ActiveSnapshot,
                       backup: BackupReceipt | None, candidate: CandidateReceipt | None) -> None: ...
    def verify_source(self, plan: TransitionPlan,
                      snapshot: ActiveSnapshot) -> ConsumerVerification: ...
    def reopen_source_routes(self, plan: TransitionPlan, snapshot: ActiveSnapshot) -> None: ...
    def verify_source_routes(self, plan: TransitionPlan,
                             snapshot: ActiveSnapshot) -> RouteVerification: ...


@dataclass(frozen=True)
class TransitionResult:
    transaction_id: str
    source_generation: str
    target_generation: str
    backup: BackupReceipt
    candidate: CandidateReceipt
    history: tuple[str, ...]


_JOURNAL_NEXT = {
    "planned": {"preflight_verified", "preflight_rejected", "aborted_before_mutation"},
    "preflight_verified": {"quiescing", "aborted_before_mutation"},
    "quiescing": {"quiesced"},
    "quiesced": {"backing_up"},
    "backing_up": {"backed_up"},
    "backed_up": {"building_candidates"},
    "building_candidates": {"candidates_built"},
    "candidates_built": {"verifying_candidates"},
    "verifying_candidates": {"candidates_verified"},
    "candidates_verified": {"switching_consumers"},
    "switching_consumers": {"consumers_switched"},
    "consumers_switched": {"verifying_consumers"},
    "verifying_consumers": {"consumers_verified"},
    "consumers_verified": {"committing_active"},
    "committing_active": {"active_committed"},
    "active_committed": {"opening_target_routes"},
    "opening_target_routes": {"target_routes_opened"},
    "target_routes_opened": {"verifying_target_routes"},
    "verifying_target_routes": {"complete"},
    "rollback_quiesce": {"rollback_quiesced"},
    "rollback_quiesced": {"restoring_source"},
    "restoring_source": {"source_restored"},
    "source_restored": {"verifying_source"},
    "verifying_source": {"source_consumers_verified"},
    "source_consumers_verified": {"opening_source_routes"},
    "opening_source_routes": {"source_routes_opened"},
    "source_routes_opened": {"verifying_source_routes"},
    "verifying_source_routes": {"rolled_back"},
    "rollback_incomplete": {"rollback_quiesce"},
    "preflight_rejected": set(),
    "aborted_before_mutation": set(),
    "complete": set(),
    "rolled_back": set(),
}
_ACTIVE_JOURNAL_PHASES = set(_JOURNAL_NEXT) - {
    "preflight_rejected", "aborted_before_mutation", "complete", "rolled_back", "rollback_incomplete"
}
for _phase in _ACTIVE_JOURNAL_PHASES:
    _JOURNAL_NEXT[_phase].add("rollback_quiesce")
for _phase in {"rollback_quiesce", "rollback_quiesced", "restoring_source", "source_restored",
               "verifying_source", "source_consumers_verified", "opening_source_routes",
               "source_routes_opened", "verifying_source_routes"}:
    _JOURNAL_NEXT[_phase].add("rollback_incomplete")
for _phase in _ACTIVE_JOURNAL_PHASES - {"planned", "preflight_verified"}:
    _JOURNAL_NEXT[_phase].add("rollback_incomplete")
_JOURNAL_TERMINAL = {"preflight_rejected", "aborted_before_mutation", "complete", "rolled_back"}
_JOURNAL_PAYLOAD_KEYS = {"snapshot", "quiesce", "backup", "candidate", "candidateLease", "failure"}
_JOURNAL_MAX_BYTES = 1024 * 1024
_CONSUMER_EXPOSURE_PHASES = {
    # Legacy journals do not prove consumers stayed stopped before the CAS.
    "switching_consumers", "consumers_switched", "verifying_consumers", "consumers_verified",
    "committing_active", "active_committed", "opening_target_routes", "target_routes_opened",
    "verifying_target_routes",
}
_SOURCE_EXPOSURE_PHASES = {"opening_source_routes", "source_routes_opened", "verifying_source_routes"}


def _journal_exposure_kind(history: object, *, stopped_before_cas: bool = False) -> str | None:
    """Return the most conservative generation exposed by durable history.

    The current phase is insufficient after a crash: the coordinator can have
    durably entered rollback_quiesce while the preceding generation had
    already accepted writes. History is append-only and records the mutation
    boundary before any consumer can be exposed.
    """
    if not isinstance(history, list):
        raise JournalError("transition journal history is unavailable")
    source_positions = [index for index, item in enumerate(history)
                        if item in _SOURCE_EXPOSURE_PHASES]
    exposure_phases = _CONSUMER_EXPOSURE_PHASES
    if stopped_before_cas:
        exposure_phases = exposure_phases - {
            "switching_consumers", "consumers_switched", "verifying_consumers", "consumers_verified"}
    target_positions = [index for index, item in enumerate(history) if item in exposure_phases]
    if not source_positions and not target_positions:
        return None
    if source_positions and (not target_positions or max(source_positions) > max(target_positions)):
        return "source"
    return "target"


def _json_safe(value: object) -> object:
    if is_dataclass(value):
        return _json_safe(asdict(value))
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise JournalError("journal payload keys must be strings")
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_safe(item) for item in value]
    if value is None or type(value) in (str, int, bool):
        return value
    raise JournalError("journal payload contains an unsupported value")


def _restore_plan(value: object) -> TransitionPlan:
    fields = {"transaction_id", "source_generation", "target_generation", "source_model", "target_model",
              "source_dimensions", "target_dimensions", "owner_ids"}
    if not isinstance(value, dict) or set(value) != fields or not isinstance(value.get("owner_ids"), list):
        raise JournalError("journal plan is invalid")
    try:
        restored = TransitionPlan(**{**value, "owner_ids": tuple(value["owner_ids"])})
        validate_plan(restored)
    except (TypeError, ValueError) as error:
        raise JournalError("journal plan is invalid") from error
    return restored


def _restore_snapshot(value: object) -> ActiveSnapshot:
    fields = {"generation", "model", "dimensions", "owner_ids"}
    if not isinstance(value, dict) or set(value) != fields or not isinstance(value.get("owner_ids"), list):
        raise JournalError("journal active snapshot is invalid")
    try:
        return ActiveSnapshot(**{**value, "owner_ids": tuple(value["owner_ids"])})
    except TypeError as error:
        raise JournalError("journal active snapshot is invalid") from error


def _restore_receipt(receipt_type: type, value: object, tuple_fields: tuple[str, ...],
                     pair_fields: tuple[str, ...] = ()):
    if not isinstance(value, dict):
        raise JournalError("journal receipt is invalid")
    restored = dict(value)
    for name in tuple_fields:
        if not isinstance(restored.get(name), list):
            raise JournalError("journal receipt inventory is invalid")
        restored[name] = tuple(restored[name])
    for name in pair_fields:
        pairs = restored.get(name)
        if not isinstance(pairs, list) or any(not isinstance(pair, list) or len(pair) != 2 for pair in pairs):
            raise JournalError("journal receipt inventory is invalid")
        restored[name] = tuple(tuple(pair) for pair in pairs)
    try:
        return receipt_type(**restored)
    except TypeError as error:
        raise JournalError("journal receipt is invalid") from error


def _restore_quiesce(value: object) -> QuiesceReceipt:
    return _restore_receipt(QuiesceReceipt, value,
                            ("owner_ids", "closed_route_owner_ids", "stopped_gateway_owner_ids"))


def _restore_backup(value: object) -> BackupReceipt:
    return _restore_receipt(BackupReceipt, value, ("owner_ids",),
                            ("lancedb_inventory_sha256_by_owner", "lancedb_records_by_owner"))


def _restore_candidate(value: object) -> CandidateReceipt:
    return _restore_receipt(CandidateReceipt, value, ("owner_ids",),
                            ("lancedb_source_inventory_sha256_by_owner",
                             "lancedb_source_metadata_sha256_by_owner",
                             "lancedb_candidate_metadata_sha256_by_owner", "lancedb_records_by_owner"))


class DurableJournal:
    """Root-owned 0600 JSON journal with flock serialization and revision CAS.

    The parent directory must already be root-owned mode 0700. The journal
    stores only transition identity, inventories, hashes, receipts and phase
    names; it must never contain credentials or user content.
    """

    def __init__(self, path: Path, *, owner_uid: int = 0):
        self.path = Path(path)
        if not self.path.is_absolute() or self.path.name in ("", ".", ".."):
            raise JournalError("journal path must be absolute")
        self.owner_uid = owner_uid
        self._check_parent()

    def _check_parent(self) -> None:
        try:
            info = self.path.parent.lstat()
        except OSError as error:
            raise JournalError("journal directory is unavailable") from error
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != self.owner_uid
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise JournalError("journal directory must be root-owned mode 0700")

    @contextmanager
    def _locked(self):
        self._check_parent()
        try:
            import fcntl
        except ImportError as error:
            raise JournalError("journal requires a platform with flock") from error
        lock_path = self.path.with_name(self.path.name + ".lock")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(lock_path, flags, 0o600)
        except OSError as error:
            raise JournalError("journal lock is unavailable") from error
        with os.fdopen(descriptor, "r+b") as lock:
            info = os.fstat(lock.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner_uid
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise JournalError("journal lock metadata is unsafe")
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def _read_unlocked(self) -> dict:
        try:
            info = self.path.lstat()
            descriptor = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as error:
            raise JournalError("journal is unavailable") from error
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.owner_uid
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or info.st_size > _JOURNAL_MAX_BYTES):
                raise JournalError("journal metadata is unsafe")
            raw = stream.read(_JOURNAL_MAX_BYTES + 1)
        if len(raw) > _JOURNAL_MAX_BYTES:
            raise JournalError("journal is too large")
        try:
            record = json.loads(raw)
            self._validate_record(record)
        except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as error:
            raise JournalError("journal contents are invalid") from error
        return record

    def _validate_record(self, record: object) -> None:
        fields = {"version", "revision", "plan", "phase", "snapshot", "quiesce", "backup",
                  "candidate", "candidateLease", "failure", "history"}
        if not isinstance(record, dict):
            raise ValueError("invalid journal envelope")
        version = record.get("version")
        expected_fields = fields | ({"contract"} if version == 2 else set())
        if (set(record) != expected_fields
                or type(version) is not int or version not in (1, 2)
                or (version == 2 and record.get("contract") != "stopped-before-cas-v1")
                or type(record.get("revision")) is not int or record["revision"] < 1
                or record.get("phase") not in _JOURNAL_NEXT
                or not isinstance(record.get("history"), list)
                or len(record["history"]) != record["revision"] or len(record["history"]) > 1024
                or any(not isinstance(item, str) for item in record["history"])
                or record["history"][-1] != record["phase"]):
            raise ValueError("invalid journal envelope")
        if any(after not in _JOURNAL_NEXT.get(before, set())
               for before, after in zip(record["history"], record["history"][1:])):
            raise ValueError("journal phase history is invalid")
        plan = _restore_plan(record["plan"])
        lease = record["candidateLease"]
        if lease is not None:
            lease_fields = {"version", "generatedAt", "expiresAt", "activeGeneration", "desiredGeneration",
                            "source", "candidate"}
            model_fields = {"modelId", "modelSha256", "dimensions", "runtimeImageId", "memorySchema",
                            "generation", "routeService", "serviceId", "taskId"}
            if (not isinstance(lease, dict) or set(lease) != lease_fields or lease.get("version") != 1
                    or type(lease.get("generatedAt")) is not int or type(lease.get("expiresAt")) is not int
                    or lease["expiresAt"] <= lease["generatedAt"]
                    or not isinstance(lease.get("source"), dict)
                    or set(lease["source"]) != model_fields
                    or not isinstance(lease.get("candidate"), dict)
                    or set(lease["candidate"]) != model_fields | {"temporaryModelId"}
                    or lease["source"].get("generation") != plan.source_generation
                    or lease["source"].get("modelId") != plan.source_model
                    or lease["source"].get("dimensions") != plan.source_dimensions
                    or lease["candidate"].get("generation") != plan.target_generation
                    or lease["candidate"].get("modelId") != plan.target_model
                    or lease["candidate"].get("dimensions") != plan.target_dimensions):
                raise ValueError("journal candidate lease does not bind to its transition plan")
        snapshot = _restore_snapshot(record["snapshot"]) if record["snapshot"] is not None else None
        quiesce = _restore_quiesce(record["quiesce"]) if record["quiesce"] is not None else None
        backup = _restore_backup(record["backup"]) if record["backup"] is not None else None
        candidate = _restore_candidate(record["candidate"]) if record["candidate"] is not None else None
        if snapshot is not None:
            _validate_snapshot(plan, snapshot)
        if quiesce is not None:
            _validate_quiesce(plan, quiesce)
        if backup is not None:
            _validate_backup(plan, backup)
        if candidate is not None:
            if backup is None:
                raise ValueError("candidate journal receipt has no backup receipt")
            _validate_candidate(plan, backup, candidate)
        if record["phase"] in _ACTIVE_JOURNAL_PHASES - {"planned"} and snapshot is None:
            raise ValueError("transition journal has no active snapshot")
        failure = record["failure"]
        if failure is not None:
            failure_fields = {"phase", "errorType", "rollbackPhase", "rollbackErrorType", "routeState"}
            if (not isinstance(failure, dict) or set(failure) != failure_fields
                    or any(not isinstance(value, str) for value in failure.values())):
                raise ValueError("invalid journal failure record")

    def _write_unlocked(self, record: dict) -> None:
        try:
            encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise JournalError("journal payload is not JSON serializable") from error
        if len(encoded) > _JOURNAL_MAX_BYTES:
            raise JournalError("journal payload is too large")
        temporary = self.path.with_name(f".{self.path.name}.{secrets.token_hex(12)}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(temporary, flags, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as error:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise JournalError("journal update was not durably committed") from error

    def create(self, plan: TransitionPlan, *, candidate_lease: dict | None = None,
               stopped_before_cas: bool = False) -> dict:
        validate_plan(plan)
        with self._locked():
            if self.path.exists() or self.path.is_symlink():
                raise JournalConflict("a journal already exists for this transaction")
            version = 2 if stopped_before_cas else 1
            record = {"version": version, "revision": 1, "plan": _json_safe(plan), "phase": "planned",
                      "snapshot": None, "quiesce": None, "backup": None, "candidate": None,
                      "candidateLease": _json_safe(candidate_lease),
                      "failure": None, "history": ["planned"]}
            if stopped_before_cas:
                record["contract"] = "stopped-before-cas-v1"
            self._write_unlocked(record)
            return record

    def read(self) -> dict:
        with self._locked():
            return self._read_unlocked()

    def advance(self, expected_revision: int, expected_phase: str, phase: str, **payload) -> dict:
        if set(payload) - _JOURNAL_PAYLOAD_KEYS:
            raise JournalError("journal update contains unsupported fields")
        with self._locked():
            record = self._read_unlocked()
            if record["revision"] != expected_revision or record["phase"] != expected_phase:
                raise JournalConflict("journal revision or phase changed")
            if phase not in _JOURNAL_NEXT.get(expected_phase, set()):
                raise JournalError("journal phase transition is invalid")
            updated = dict(record)
            updated["revision"] += 1
            updated["phase"] = phase
            updated["history"] = [*record["history"], phase]
            for name, value in payload.items():
                updated[name] = _json_safe(value)
            self._validate_record(updated)
            self._write_unlocked(updated)
            return updated


@dataclass(frozen=True)
class TransitionRecoveryResult:
    transaction_id: str
    state: str
    history: tuple[str, ...]


def _owner_tuple(value: object, label: str) -> tuple[str, ...]:
    if (not isinstance(value, tuple) or any(not isinstance(owner, str) or not _OWNER.fullmatch(owner)
                                            for owner in value)
            or tuple(sorted(set(value))) != value):
        raise ValueError(f"invalid {label}")
    return value


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def _count(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid {label}")
    return value


def _owner_pairs(value: object, owners: tuple[str, ...], label: str, *, digest: bool) -> dict[str, object]:
    if not isinstance(value, tuple) or any(not isinstance(row, tuple) or len(row) != 2 for row in value):
        raise ValueError(f"invalid {label}")
    keys = tuple(row[0] for row in value)
    if keys != owners:
        raise ValueError(f"incomplete {label}")
    result: dict[str, object] = {}
    for owner, item in value:
        if digest:
            _digest(item, label)
        else:
            _count(item, label)
        result[owner] = item
    return result


def validate_plan(plan: TransitionPlan) -> None:
    if (not isinstance(plan, TransitionPlan)
            or not isinstance(plan.transaction_id, str) or not re.fullmatch(r"[a-f0-9]{24}", plan.transaction_id)
            or not isinstance(plan.source_generation, str) or not _GENERATION.fullmatch(plan.source_generation)
            or not isinstance(plan.target_generation, str) or not _GENERATION.fullmatch(plan.target_generation)
            or plan.source_generation == plan.target_generation
            or not isinstance(plan.source_model, str) or not _MODEL.fullmatch(plan.source_model)
            or not isinstance(plan.target_model, str) or not _MODEL.fullmatch(plan.target_model)
            or type(plan.source_dimensions) is not int or not 1 <= plan.source_dimensions <= 65536
            or type(plan.target_dimensions) is not int or not 1 <= plan.target_dimensions <= 65536):
        raise ValueError("invalid embedding transition plan")
    _owner_tuple(plan.owner_ids, "transition owner inventory")


def _validate_snapshot(plan: TransitionPlan, snapshot: ActiveSnapshot) -> None:
    if (not isinstance(snapshot, ActiveSnapshot) or snapshot.generation != plan.source_generation
            or snapshot.model != plan.source_model or type(snapshot.dimensions) is not int
            or snapshot.dimensions != plan.source_dimensions
            or _owner_tuple(snapshot.owner_ids, "active owner inventory") != plan.owner_ids):
        raise ValueError("active source differs from transition plan")


def _validate_quiesce(plan: TransitionPlan, receipt: QuiesceReceipt) -> None:
    if not isinstance(receipt, QuiesceReceipt):
        raise ValueError("quiesce receipt has an invalid shape")
    webui_identity = (receipt.openwebui_service_id, receipt.openwebui_task_id,
                      receipt.openwebui_node_id, receipt.openwebui_image,
                      receipt.openwebui_service_spec_sha256)
    identity_present = any(value is not None for value in webui_identity)
    if (receipt.source_generation != plan.source_generation
            or _owner_tuple(receipt.owner_ids, "quiesce owner inventory") != plan.owner_ids
            or _owner_tuple(receipt.closed_route_owner_ids, "closed route inventory") != plan.owner_ids
            or _owner_tuple(receipt.stopped_gateway_owner_ids, "stopped Gateway inventory") != plan.owner_ids
            or receipt.openwebui_stopped is not True or receipt.writes_stopped is not True
            or (identity_present and (any(not isinstance(value, str) for value in webui_identity)
                or not re.fullmatch(r"[a-z0-9]{25}", receipt.openwebui_service_id)
                or not re.fullmatch(r"[a-z0-9]{25}", receipt.openwebui_task_id)
                or not re.fullmatch(r"[a-z0-9]{25}", receipt.openwebui_node_id)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}", receipt.openwebui_image)
                or not (re.search(r"@sha256:[a-f0-9]{64}$", receipt.openwebui_image)
                        or ("@" not in receipt.openwebui_image
                            and ":" in receipt.openwebui_image.rsplit("/", 1)[-1]
                            and receipt.openwebui_image.rsplit(":", 1)[-1].lower() not in ("", "latest")))
                or not re.fullmatch(r"[a-f0-9]{64}", receipt.openwebui_service_spec_sha256)))):
        raise ValueError("quiesce did not fence every embedding writer")


def _validate_backup(plan: TransitionPlan, receipt: BackupReceipt) -> None:
    if (not isinstance(receipt, BackupReceipt) or receipt.source_generation != plan.source_generation
            or _owner_tuple(receipt.owner_ids, "backup owner inventory") != plan.owner_ids):
        raise ValueError("backup generation or owner inventory differs")
    for value, name in ((receipt.openwebui_archive_sha256, "Open WebUI backup"),
                        (receipt.webui_database_sha256, "Open WebUI database backup")):
        _digest(value, name)
    chroma_values = (receipt.chroma_inventory_sha256, receipt.chroma_collections, receipt.chroma_records)
    if all(value is None for value in chroma_values):
        pass
    elif all(value is not None for value in chroma_values):
        _digest(receipt.chroma_inventory_sha256, "Chroma source inventory")
        _count(receipt.chroma_collections, "Chroma collection count")
        _count(receipt.chroma_records, "Chroma record count")
    else:
        raise ValueError("Chroma source inventory must be complete or deferred to the archive-bound candidate")
    _owner_pairs(receipt.lancedb_inventory_sha256_by_owner, plan.owner_ids,
                 "LanceDB backup inventory", digest=True)
    if receipt.lancedb_records_by_owner:
        _owner_pairs(receipt.lancedb_records_by_owner, plan.owner_ids,
                     "LanceDB backup record inventory", digest=False)


def _validate_candidate(plan: TransitionPlan, backup: BackupReceipt, receipt: CandidateReceipt) -> None:
    if (not isinstance(receipt, CandidateReceipt) or receipt.source_generation != plan.source_generation
            or receipt.target_generation != plan.target_generation or receipt.target_model != plan.target_model
            or receipt.target_dimensions != plan.target_dimensions
            or _owner_tuple(receipt.owner_ids, "candidate owner inventory") != plan.owner_ids):
        raise ValueError("candidate identity differs from transition plan")
    source_inventory = _owner_pairs(receipt.lancedb_source_inventory_sha256_by_owner, plan.owner_ids,
                                    "LanceDB source inventory", digest=True)
    if source_inventory != _owner_pairs(backup.lancedb_inventory_sha256_by_owner, plan.owner_ids,
                                        "LanceDB backup inventory", digest=True):
        raise ValueError("LanceDB reindex source differs from its verified backup")
    source_metadata = _owner_pairs(receipt.lancedb_source_metadata_sha256_by_owner, plan.owner_ids,
                                   "LanceDB source metadata inventory", digest=True)
    target_metadata = _owner_pairs(receipt.lancedb_candidate_metadata_sha256_by_owner, plan.owner_ids,
                                   "LanceDB candidate metadata inventory", digest=True)
    if source_metadata != target_metadata:
        raise ValueError("LanceDB content or metadata changed during reindex")
    rows = _owner_pairs(receipt.lancedb_records_by_owner, plan.owner_ids,
                        "LanceDB candidate record inventory", digest=False)
    if (backup.lancedb_records_by_owner
            and rows != _owner_pairs(backup.lancedb_records_by_owner, plan.owner_ids,
                                     "LanceDB backup record inventory", digest=False)):
        raise ValueError("LanceDB record count differs from its backup")
    source_chroma = _digest(receipt.chroma_source_inventory_sha256, "Chroma source inventory")
    candidate_chroma = _digest(receipt.chroma_candidate_inventory_sha256, "Chroma candidate inventory")
    if backup.chroma_inventory_sha256 is not None:
        # Source inventory includes source vectors, so a successful dimension
        # migration necessarily has a different candidate inventory digest.
        # Candidate content preservation is checked by the independent Chroma
        # verifier; this layer binds the source and logical record counts.
        chroma_matches = (source_chroma == backup.chroma_inventory_sha256
                          and _count(receipt.chroma_collections, "Chroma collection count") == backup.chroma_collections
                          and _count(receipt.chroma_records, "Chroma record count") == backup.chroma_records)
    else:
        chroma_matches = (receipt.chroma_backup_archive_sha256 == backup.openwebui_archive_sha256
                          and source_chroma == candidate_chroma)
    if (not chroma_matches
            or _count(receipt.chroma_dimensions, "Chroma embedding dimensions") != plan.target_dimensions):
        raise ValueError("Chroma candidate differs from its verified source inventory")


def _validate_candidate_proof(plan: TransitionPlan, proof: CandidateVerification) -> None:
    if (not isinstance(proof, CandidateVerification) or proof.source_generation != plan.source_generation
            or proof.target_generation != plan.target_generation or proof.target_model != plan.target_model
            or proof.target_dimensions != plan.target_dimensions
            or _owner_tuple(proof.owner_ids, "verified candidate owner inventory") != plan.owner_ids
            or any(value is not True for value in (
                proof.lancedb_dimensions_verified, proof.lancedb_rows_and_metadata_verified,
                proof.chroma_dimensions_verified, proof.chroma_ids_texts_and_metadata_verified,
                proof.inference_verified, proof.candidate_isolated_from_users, proof.sources_unchanged))):
        raise ValueError("candidate verification is incomplete")


def _validate_consumer_proof(plan: TransitionPlan, proof: ConsumerVerification, *, source: bool = False) -> None:
    generation = plan.source_generation if source else plan.target_generation
    model = plan.source_model if source else plan.target_model
    dimensions = plan.source_dimensions if source else plan.target_dimensions
    if (not isinstance(proof, ConsumerVerification) or proof.generation != generation or proof.model != model
            or proof.dimensions != dimensions
            or _owner_tuple(proof.owner_ids, "consumer owner inventory") != plan.owner_ids
            or any(value is not True for value in (proof.gateways_ready, proof.openwebui_ready,
                                                   proof.authenticated_embedding_inference,
                                                   proof.permissions_current, proof.consumer_configs_match))):
        raise ValueError("consumer verification is incomplete")


def _validate_route_proof(plan: TransitionPlan, proof: RouteVerification, *, source: bool = False) -> None:
    generation = plan.source_generation if source else plan.target_generation
    if (not isinstance(proof, RouteVerification) or proof.generation != generation
            or _owner_tuple(proof.owner_ids, "route owner inventory") != plan.owner_ids
            or any(value is not True for value in (proof.owner_routes_match, proof.openwebui_route_matches,
                                                   proof.no_stale_target_routes))):
        raise ValueError("route verification is incomplete")


def _failure_record(phase: str, error_type: str, *, rollback_phase: str = "",
                    rollback_error_type: str = "", route_state: str = "") -> dict[str, str]:
    return {"phase": phase, "errorType": error_type, "rollbackPhase": rollback_phase,
            "rollbackErrorType": rollback_error_type, "routeState": route_state}


def recover_interrupted_transition(operations: TransitionOperations,
                                   journal: DurableJournal) -> TransitionRecoveryResult:
    """Restore the source generation after a process restart during a switch.

    A crash before ``quiescing`` cannot have mutated consumers and is recorded
    as an abort. Every later nonterminal phase is recovered conservatively:
    re-establish the write/route fence, restore the source, verify it, re-check
    current policy, and reopen source routes only after those proofs pass.
    """
    record = journal.read()
    plan = _restore_plan(record["plan"])
    phase = record["phase"]
    history = list(record["history"])

    def advance(next_phase: str, **payload) -> None:
        nonlocal record
        record = journal.advance(record["revision"], record["phase"], next_phase, **payload)
        history.append(next_phase)

    if phase in _JOURNAL_TERMINAL:
        if phase in ("complete", "rolled_back"):
            finalize = getattr(operations, "complete_transition_fence", None)
            if callable(finalize):
                verify_terminal = getattr(operations, "verify_terminal_transition", None)
                if not callable(verify_terminal):
                    raise JournalError("terminal transition fence has no re-attestation adapter")
                verify_terminal(plan, record)
                finalize(plan)
        return TransitionRecoveryResult(plan.transaction_id, phase, tuple(history))
    failure = record.get("failure")
    if (phase == "rollback_incomplete" and isinstance(failure, dict)
            and failure.get("rollbackPhase") in ("exposure_recovery_required", "source_exposure_recovery_required")):
        # A prior run already fenced an exposed generation. Reconfirm the
        # fence on every retry, but never fall through to snapshot restore.
        fence = operations.quiesce(plan)
        _validate_quiesce(plan, fence)
        source_exposure = failure.get("rollbackPhase") == "source_exposure_recovery_required"
        raise RollbackIncomplete(
            failure.get("phase", phase), failure.get("errorType", "ProcessRestart"),
            failure["rollbackPhase"],
            "SourceGenerationMayHaveAcceptedWrites" if source_exposure else "TargetGenerationMayHaveAcceptedWrites",
            "source_exposure_fenced" if source_exposure else "consumer_exposure_fenced", tuple(history))
    if phase in ("planned", "preflight_verified"):
        advance("aborted_before_mutation")
        return TransitionRecoveryResult(plan.transaction_id, "aborted_before_mutation", tuple(history))

    snapshot_value = record.get("snapshot")
    if snapshot_value is None:
        raise JournalError("interrupted transition has no source snapshot")
    snapshot = _restore_snapshot(snapshot_value)
    _validate_snapshot(plan, snapshot)
    quiesce_value = record.get("quiesce")
    backup_value = record.get("backup")
    candidate_value = record.get("candidate")
    backup = _restore_backup(backup_value) if backup_value is not None else None
    candidate = _restore_candidate(candidate_value) if candidate_value is not None else None
    failed_phase = phase

    # A crash can leave the journal at rollback_quiesce (or a later rollback
    # phase) after an earlier consumer exposure. Never infer "safe to restore"
    # from that current phase: the append-only history is the durable exposure
    # barrier. Re-fence on every retry and stop before any snapshot write.
    exposure_kind = _journal_exposure_kind(
        record["history"], stopped_before_cas=record.get("contract") == "stopped-before-cas-v1")
    if exposure_kind is not None:
        recovery_phase = ("source_exposure_recovery_required" if exposure_kind == "source"
                          else "exposure_recovery_required")
        error_type = ("SourceGenerationMayHaveAcceptedWrites" if exposure_kind == "source"
                      else "TargetGenerationMayHaveAcceptedWrites")
        try:
            fence = operations.quiesce(plan)
            _validate_quiesce(plan, fence)
        except BaseException as error:
            # Unknown fencing state is still a hard stop; never fall through
            # to restore_source, even when the journal update also fails.
            if phase != "rollback_incomplete":
                try:
                    advance("rollback_incomplete", failure=_failure_record(
                        failed_phase, "ProcessRestart", rollback_phase=recovery_phase,
                        rollback_error_type=error_type, route_state="unknown"))
                except BaseException:
                    pass
            raise RollbackIncomplete(
                failed_phase, "ProcessRestart", recovery_phase,
                type(error).__name__, "unknown", tuple(history)) from None
        if phase != "rollback_incomplete":
            advance("rollback_incomplete", failure=_failure_record(
                failed_phase, "ProcessRestart", rollback_phase=recovery_phase,
                rollback_error_type=error_type,
                route_state="source_exposure_fenced" if exposure_kind == "source"
                else "consumer_exposure_fenced"))
        raise RollbackIncomplete(
            failed_phase, "ProcessRestart", recovery_phase, error_type,
            "source_exposure_fenced" if exposure_kind == "source"
            else "consumer_exposure_fenced", tuple(history))

    rollback_phase = "rollback_quiesce"
    route_state = "unknown"
    source_exposure_possible = False
    try:
        advance("rollback_quiesce", failure=_failure_record(failed_phase, "ProcessRestart"))
        fence = operations.quiesce(plan)
        _validate_quiesce(plan, fence)
        route_state = "closed"
        advance("rollback_quiesced", quiesce=fence)

        # Exposure was already classified from the complete durable history
        # above, including the stopped-before-CAS contract. Reclassifying the
        # current phase as a legacy journal would block safe source recovery.
        rollback_phase = "rollback_restore_source"
        advance("restoring_source")
        if backup is None and candidate is None:
            # A failed quiesce or backup job can leave no durable snapshot.
            # Source data is still untouched only before candidate construction
            # and consumer switch; require that exact history before proving it
            # in place instead of attempting a destructive restore.
            safe_prebackup_phase = failed_phase in ("quiesce", "backup") or (
                failed_phase == "quiescing"
                and getattr(operations, "stopped_before_cas_contract", None) == "stopped-before-cas-v1")
            if not safe_prebackup_phase or "candidates_built" in history:
                raise JournalError("source restore has no backup after a storage mutation boundary")
            verify_unmutated = getattr(operations, "verify_unmutated_source", None)
            if not callable(verify_unmutated):
                raise JournalError("source backup is absent and in-place source proof is unavailable")
            verify_unmutated(plan, snapshot)
        else:
            operations.restore_source(plan, snapshot, backup, candidate)
        advance("source_restored")

        rollback_phase = "rollback_verify_source"
        advance("verifying_source")
        _validate_consumer_proof(plan, operations.verify_source(plan, snapshot), source=True)
        advance("source_consumers_verified")

        rollback_phase = "rollback_reopen_source_routes"
        operations.revalidate(plan, snapshot, "before_open_source_routes")
        advance("opening_source_routes")
        # The adapter may publish routes and then raise before returning. The
        # durable opening phase and this in-process flag both fence recovery:
        # a later retry must never restore an older snapshot over new writes.
        source_exposure_possible = True
        operations.reopen_source_routes(plan, snapshot)
        route_state = "open_unverified"
        advance("source_routes_opened")

        rollback_phase = "rollback_verify_source_routes"
        advance("verifying_source_routes")
        _validate_route_proof(plan, operations.verify_source_routes(plan, snapshot), source=True)
        route_state = "source_verified"
        advance("rolled_back", failure=None)
        finalize_fence = getattr(operations, "complete_transition_fence", None)
        if callable(finalize_fence):
            try:
                finalize_fence(plan)
            except BaseException as error:
                # `rolled_back` is already a durable terminal state. Do not
                # rewrite it to rollback_incomplete or replay storage restore
                # after a receipt/marker retirement failure; terminal repair
                # must resume from the journal on the next cycle.
                raise RollbackIncomplete(
                    failed_phase, "ProcessRestart", "rollback_terminal_release",
                    type(error).__name__, "source_verified", tuple(history)) from None
        return TransitionRecoveryResult(plan.transaction_id, "rolled_back", tuple(history))
    except BaseException as error:
        if isinstance(error, RollbackIncomplete):
            # The exposure barrier already journaled its precise recovery
            # state. Do not collapse it into the generic rollback wrapper.
            raise
        if source_exposure_possible:
            try:
                fence = operations.quiesce(plan)
                _validate_quiesce(plan, fence)
                route_state = "source_exposure_fenced"
            except BaseException:
                route_state = "unknown"
            try:
                advance("rollback_incomplete", failure=_failure_record(
                    failed_phase, "ProcessRestart", rollback_phase="source_exposure_recovery_required",
                    rollback_error_type="SourceGenerationMayHaveAcceptedWrites", route_state=route_state))
            except BaseException:
                pass
            raise RollbackIncomplete(failed_phase, "ProcessRestart", "source_exposure_recovery_required",
                                     "SourceGenerationMayHaveAcceptedWrites", route_state,
                                     tuple(history)) from None
        rollback_error_type = type(error).__name__
        if route_state != "closed":
            try:
                fence = operations.quiesce(plan)
                _validate_quiesce(plan, fence)
                route_state = "closed"
            except BaseException:
                route_state = "unknown"
        try:
            advance("rollback_incomplete", failure=_failure_record(
                failed_phase, "ProcessRestart", rollback_phase=rollback_phase,
                rollback_error_type=rollback_error_type, route_state=route_state))
        except BaseException:
            pass
        raise RollbackIncomplete(failed_phase, "ProcessRestart", rollback_phase,
                                 rollback_error_type, route_state, tuple(history)) from None


def run_transition(plan: TransitionPlan, operations: TransitionOperations, *,
                   journal: DurableJournal | None = None) -> TransitionResult:
    """Run a whole-generation switch; optionally persist every mutation boundary.

    A controller that supplies a journal must call
    ``recover_interrupted_transition`` before attempting a new transaction
    after restart. Mutating operations must be idempotent by transaction ID.
    """
    validate_plan(plan)
    lease_snapshot = None
    snapshotter = getattr(operations, "journal_input_snapshot", None)
    if callable(snapshotter):
        lease_snapshot = snapshotter(plan)
    stopped_contract = getattr(operations, "stopped_before_cas_contract", None) == "stopped-before-cas-v1"
    record = journal.create(plan, candidate_lease=lease_snapshot,
                            stopped_before_cas=stopped_contract) if journal is not None else None

    def advance(phase_name: str, **payload) -> None:
        nonlocal record
        if journal is not None:
            record = journal.advance(record["revision"], record["phase"], phase_name, **payload)

    try:
        snapshot = operations.inspect_active(plan)
        _validate_snapshot(plan, snapshot)
        operations.revalidate(plan, snapshot, "before_quiesce")
        advance("preflight_verified", snapshot=snapshot)
    except BaseException as error:
        if journal is not None and record is not None and record["phase"] == "planned":
            try:
                advance("preflight_rejected", failure=_failure_record("preflight", type(error).__name__))
            except BaseException:
                pass
        raise TransitionRejected("preflight", type(error).__name__) from None

    history: list[str] = ["preflight_verified"]
    phase = "quiesce"
    exposure_possible = False
    source_exposure_possible = False
    backup: BackupReceipt | None = None
    candidate: CandidateReceipt | None = None
    try:
        advance("quiescing")
        quiesce = operations.quiesce(plan)
        _validate_quiesce(plan, quiesce)
        advance("quiesced", quiesce=quiesce)
        history.append("quiesced")

        phase = "backup"
        advance("backing_up")
        operations.revalidate(plan, snapshot, "before_backup")
        backup = operations.backup(plan, quiesce)
        _validate_backup(plan, backup)
        advance("backed_up", backup=backup)
        history.append("backed_up")

        phase = "reindex"
        advance("building_candidates")
        operations.revalidate(plan, snapshot, "before_reindex")
        candidate = operations.build_candidates(plan, backup)
        _validate_candidate(plan, backup, candidate)
        advance("candidates_built", candidate=candidate)
        history.append("candidates_built")

        phase = "verify_candidates"
        advance("verifying_candidates")
        proof = operations.verify_candidates(plan, backup, candidate)
        _validate_candidate_proof(plan, proof)
        advance("candidates_verified")
        history.append("candidates_verified")

        phase = "switch_consumers"
        operations.revalidate(plan, snapshot, "before_switch")
        if not stopped_contract:
            # Legacy adapters have no durable proof that both writers stayed
            # stopped while switching, so retain the historical exposure fence.
            exposure_possible = True
        advance("switching_consumers")
        operations.switch_consumers(plan, backup, candidate)
        advance("consumers_switched")
        history.append("consumers_switched")

        phase = "verify_consumers"
        advance("verifying_consumers")
        _validate_consumer_proof(plan, operations.verify_consumers(plan, candidate))
        advance("consumers_verified")
        history.append("consumers_verified")

        phase = "commit_active"
        advance("committing_active")
        operations.revalidate(plan, snapshot, "before_commit")
        exposure_possible = True
        operations.commit_active(plan, candidate)
        advance("active_committed")
        history.append("active_generation_committed")

        phase = "reopen_target_routes"
        advance("opening_target_routes")
        operations.revalidate(plan, snapshot, "before_open_target_routes")
        operations.reopen_target_routes(plan, candidate)
        advance("target_routes_opened")
        history.append("target_routes_opened")

        phase = "verify_target_routes"
        advance("verifying_target_routes")
        _validate_route_proof(plan, operations.verify_target_routes(plan, candidate))
        advance("complete")
        finalize_fence = getattr(operations, "complete_transition_fence", None)
        if callable(finalize_fence):
            finalize_fence(plan)
        history.append("target_routes_verified")
        history.append("complete")
        return TransitionResult(plan.transaction_id, plan.source_generation, plan.target_generation,
                                backup, candidate, tuple(history))
    except BaseException as error:
        failed_phase = phase
        error_type = type(error).__name__

    # Once the terminal journal write is durable, cleanup is recovery work;
    # attempting normal rollback would contradict the terminal phase and can
    # overwrite live target writes. Keep every remaining fence in place.
    try:
        durable = journal.read()
    except BaseException:
        durable = None
    if isinstance(durable, dict) and durable.get("phase") in ("complete", "rolled_back"):
        raise RollbackIncomplete(failed_phase, error_type, "terminal_fence_repair_required",
                                 "TerminalCleanupUnconfirmed", "terminal_fence_pending",
                                 tuple(history)) from None

    rollback_phase = "rollback_quiesce"
    route_state = "unknown"
    journal_error: BaseException | None = None
    try:
        advance("rollback_quiesce", failure=_failure_record(failed_phase, error_type))
    except BaseException as error:
        journal_error = error
    try:
        # The failed operation may have partially changed a service or route.
        # Re-establish the complete write fence before restoring any source.
        rollback_fence = operations.quiesce(plan)
        _validate_quiesce(plan, rollback_fence)
        route_state = "closed"
        if exposure_possible:
            # The journal advanced to switching_consumers before invoking
            # consumer mutation. Open WebUI or a partially reopened owner may
            # already have accepted writes; fencing cannot make the old
            # snapshot safe to restore. Preserve both generations.
            rollback_phase = "exposure_recovery_required"
            advance("rollback_incomplete", failure=_failure_record(
                failed_phase, error_type, rollback_phase=rollback_phase,
                rollback_error_type="TargetGenerationMayHaveAcceptedWrites",
                route_state="consumer_exposure_fenced"))
            raise RollbackIncomplete(failed_phase, error_type, rollback_phase,
                                     "TargetGenerationMayHaveAcceptedWrites",
                                     "consumer_exposure_fenced", tuple(history))
        if rollback_phase in ("rollback_reopen_source_routes", "rollback_verify_source_routes"):
            advance("rollback_incomplete", failure=_failure_record(
                failed_phase, error_type, rollback_phase="source_exposure_recovery_required",
                rollback_error_type="SourceGenerationMayHaveAcceptedWrites",
                route_state="source_exposure_fenced"))
            raise RollbackIncomplete(failed_phase, error_type, "source_exposure_recovery_required",
                                     "SourceGenerationMayHaveAcceptedWrites",
                                     "source_exposure_fenced", tuple(history))
        if journal_error is not None:
            raise journal_error
        advance("rollback_quiesced", quiesce=rollback_fence)
        history.append("rollback_quiesced")

        rollback_phase = "rollback_restore_source"
        advance("restoring_source")
        if backup is None and candidate is None:
            safe_prebackup_phase = failed_phase in ("quiesce", "backup") or (
                failed_phase == "quiescing"
                and record.get("contract") == "stopped-before-cas-v1"
                and getattr(operations, "stopped_before_cas_contract", None) == "stopped-before-cas-v1")
            if not safe_prebackup_phase or "candidates_built" in history:
                raise JournalError("source restore has no backup after a storage mutation boundary")
            verify_unmutated = getattr(operations, "verify_unmutated_source", None)
            if not callable(verify_unmutated):
                raise JournalError("source backup is absent and in-place source proof is unavailable")
            verify_unmutated(plan, snapshot)
        else:
            operations.restore_source(plan, snapshot, backup, candidate)
        advance("source_restored")
        history.append("source_restored")

        rollback_phase = "rollback_verify_source"
        advance("verifying_source")
        _validate_consumer_proof(plan, operations.verify_source(plan, snapshot), source=True)
        advance("source_consumers_verified")
        history.append("source_consumers_verified")

        rollback_phase = "rollback_reopen_source_routes"
        operations.revalidate(plan, snapshot, "before_open_source_routes")
        advance("opening_source_routes")
        source_exposure_possible = True
        operations.reopen_source_routes(plan, snapshot)
        route_state = "open_unverified"
        advance("source_routes_opened")
        history.append("source_routes_opened")

        rollback_phase = "rollback_verify_source_routes"
        advance("verifying_source_routes")
        _validate_route_proof(plan, operations.verify_source_routes(plan, snapshot), source=True)
        route_state = "source_verified"
        advance("rolled_back", failure=None)
        finalize_fence = getattr(operations, "complete_transition_fence", None)
        if callable(finalize_fence):
            finalize_fence(plan)
        history.append("source_routes_verified")
    except BaseException as rollback_error:
        if isinstance(rollback_error, RollbackIncomplete):
            raise
        if source_exposure_possible:
            # A partial source reopen can accept new writes even when the
            # adapter raised before returning its success receipt. Re-fence
            # every writer before recording manual recovery, and never replay
            # the older source backup over those writes.
            try:
                fence = operations.quiesce(plan)
                _validate_quiesce(plan, fence)
                route_state = "source_exposure_fenced"
            except BaseException:
                route_state = "unknown"
            try:
                advance("rollback_incomplete", failure=_failure_record(
                    failed_phase, error_type, rollback_phase="source_exposure_recovery_required",
                    rollback_error_type="SourceGenerationMayHaveAcceptedWrites", route_state=route_state))
            except BaseException:
                pass
            raise RollbackIncomplete(failed_phase, error_type, "source_exposure_recovery_required",
                                     "SourceGenerationMayHaveAcceptedWrites", route_state,
                                     tuple(history)) from None
        if route_state != "closed":
            try:
                fence = operations.quiesce(plan)
                _validate_quiesce(plan, fence)
                route_state = "closed"
                history.append("rollback_requiesced")
            except BaseException:
                route_state = "unknown"
        try:
            advance("rollback_incomplete", failure=_failure_record(
                failed_phase, error_type, rollback_phase=rollback_phase,
                rollback_error_type=type(rollback_error).__name__, route_state=route_state))
        except BaseException:
            pass
        raise RollbackIncomplete(failed_phase, error_type, rollback_phase,
                                 type(rollback_error).__name__, route_state, tuple(history)) from None

    raise TransitionRolledBack(failed_phase, error_type, tuple(history)) from None


def run_or_recover_transition(plan: TransitionPlan, operations: TransitionOperations,
                              journal: DurableJournal) -> TransitionResult | TransitionRecoveryResult:
    """Run a new transition once, or recover/verify the existing transaction.

    The caller allocates one protected journal per transaction and passes that
    same journal on every retry. An active journal is always recovered to the
    source generation before this function returns; the target transition is
    never silently restarted after rollback. Terminal journals are idempotent:
    completed and rolled-back states are returned only after read-only live
    verification, while preflight rejection/abort is returned without writes.

    This function is orchestration only. A deployment must still supply an
    independently verified ``TransitionOperations`` adapter; this module does
    not infer Docker, model, permission, index, or route state from receipts.
    """
    validate_plan(plan)
    journal_path = journal.path
    try:
        existing = journal_path.lstat()
    except FileNotFoundError:
        return run_transition(plan, operations, journal=journal)
    except OSError as error:
        raise JournalError("transition journal is unavailable") from error
    if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
        raise JournalError("transition journal path is unsafe")

    record = journal.read()
    if _restore_plan(record["plan"]) != plan:
        raise JournalConflict("journal belongs to a different transaction plan")
    phase = record["phase"]
    history = tuple(record["history"])

    if phase in ("preflight_rejected", "aborted_before_mutation"):
        return TransitionRecoveryResult(plan.transaction_id, phase, history)

    if phase == "complete":
        expected = ActiveSnapshot(plan.target_generation, plan.target_model,
                                  plan.target_dimensions, plan.owner_ids)
        if operations.inspect_active(plan) != expected:
            raise JournalConflict("completed transition no longer matches the active snapshot")
        if record["backup"] is None or record["candidate"] is None:
            raise JournalError("completed transition has no backup or candidate receipt")
        backup = _restore_backup(record["backup"])
        candidate = _restore_candidate(record["candidate"])
        _validate_backup(plan, backup)
        _validate_candidate(plan, backup, candidate)
        terminal_verifier = getattr(operations, "verify_terminal_transition", None)
        fence_finalizer = getattr(operations, "complete_transition_fence", None)
        if callable(fence_finalizer):
            if not callable(terminal_verifier):
                raise JournalError("terminal transition fence has no re-attestation adapter")
            terminal_verifier(plan, record)
            fence_finalizer(plan)
            return TransitionRecoveryResult(plan.transaction_id, "complete", history)
        _validate_consumer_proof(plan, operations.verify_consumers(plan, candidate))
        _validate_route_proof(plan, operations.verify_target_routes(plan, candidate))
        return TransitionResult(plan.transaction_id, plan.source_generation,
                                plan.target_generation, backup, candidate, history)

    if phase == "rolled_back":
        if record["snapshot"] is None:
            raise JournalError("rolled-back transition has no source snapshot")
        snapshot = _restore_snapshot(record["snapshot"])
        _validate_snapshot(plan, snapshot)
        if operations.inspect_active(plan) != snapshot:
            raise JournalConflict("rolled-back transition no longer matches the source snapshot")
        terminal_verifier = getattr(operations, "verify_terminal_transition", None)
        fence_finalizer = getattr(operations, "complete_transition_fence", None)
        if callable(fence_finalizer):
            if not callable(terminal_verifier):
                raise JournalError("terminal transition fence has no re-attestation adapter")
            terminal_verifier(plan, record)
            fence_finalizer(plan)
            return TransitionRecoveryResult(plan.transaction_id, "rolled_back", history)
        _validate_consumer_proof(plan, operations.verify_source(plan, snapshot), source=True)
        _validate_route_proof(plan, operations.verify_source_routes(plan, snapshot), source=True)
        return TransitionRecoveryResult(plan.transaction_id, "rolled_back", history)

    # All nonterminal phases recover conservatively: close writes/routes,
    # restore and verify the source, and reopen the source only after CAS policy
    # revalidation. A subsequent attempt must receive a new transaction ID and
    # a new journal path after the owner explicitly requests it.
    return recover_interrupted_transition(operations, journal)
