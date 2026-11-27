"""Upgrade only the images of attested baseline runtimes."""
from __future__ import annotations

import copy
import json
import math
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time

from active_bundle import validate_bundle
from desired import NO_MEMORY_BUDGET, read_protected_json
from inventory_topology import operation_owner, target_image
from probe_job import assert_current_task, inspect_one, run_probe
from publish_ready import atomic_private_json, current_request, publish
import release_evidence
import release_fences
import release_guard
import release_lock
import release_transaction as transaction


class RuntimeUpgradeError(RuntimeError):
    pass


IMAGE = re.compile(r"sha256:[a-f0-9]{64}")
def _records(profile, api, evidence, installed, pins):
    for model in evidence["active"]["inference"]:
        instance = model["instance"]
        policy = installed["instances"][instance]
        configured = profile["inference"]["instances"][instance]
        node = policy["node"]
        node_storage = profile["nodes"].get(node, {}).get("storage", {}).get("root", profile["storage"]["root"])
        if (node not in profile["nodes"] or configured["node"] != node or configured["service"] != policy["service"]
                or configured["role"] != model["role"]
                or policy["dataRoot"] != str(Path(node_storage) / configured["data"])):
            raise RuntimeUpgradeError("runtime placement or data root differs from the profile")
        name = profile["stack"] + "_" + policy["service"]
        service = transaction._inspect(api, name, evidence["runtimes"][instance]["serviceId"])
        spec = service["Spec"]
        container = spec["TaskTemplate"]["ContainerSpec"]
        options = spec.get("UpdateConfig") or {}
        if (evidence["runtimes"][instance]["spec"] != spec
                or spec.get("Labels", {}).get("com.docker.stack.namespace") != profile["stack"]
                or spec.get("Mode", {}).get("Replicated", {}).get("Replicas") != 1
                or options.get("Order", "stop-first") != "stop-first"
                or not isinstance(container.get("Image"), str)
                or not IMAGE.fullmatch(pins["instances"][instance])):
            raise RuntimeUpgradeError("runtime is not an eligible stop-first baseline service")
        yield model, service


def _target_spec(record):
    target = copy.deepcopy(record["old"])
    target["TaskTemplate"]["ContainerSpec"]["Image"] = record["newImageId"]
    return target


def _update(api, lease, record, *, rollback):
    old = record["old"]
    target = _target_spec(record)
    if record["oldImageId"] == record["newImageId"]:
        target = old
    current = transaction._inspect(api, old["Name"], record["id"])
    desired_spec = old if rollback else target
    previous_spec = target if rollback else old
    if current["Spec"] not in (previous_spec, desired_spec):
        raise RuntimeUpgradeError("runtime specification changed outside the transaction")
    transaction._update(api, old["Name"], record["id"], (previous_spec, desired_spec),
                        desired_spec, lease.verify_lock)


def _probe_ready(api, lease, record, installed, pins, stack, budgets, *, synthetic=False, fence=None):
    """Wait for the exact task from the selected image before starting inference probes."""
    model = record["model"]
    expected = record["old"] if pins["instances"][model["instance"]] == record["oldImageId"] else _target_spec(record)
    deadline = time.monotonic() + 720
    while time.monotonic() < deadline:
        lease.verify_lock()
        service = transaction._inspect(api, expected["Name"], record["id"])
        status = (service.get("UpdateStatus") or {}).get("State")
        if service["Spec"] != expected or status in {"paused", "rollback_started", "rollback_paused"}:
            raise RuntimeUpgradeError("runtime update diverged from the expected specification")
        try:
            request = current_request(model, installed, pins, stack, budgets)
        except ValueError:
            time.sleep(5)
            continue
        if request["serviceId"] != record["id"] or request["nodeId"] != record["nodeId"]:
            raise RuntimeUpgradeError("runtime moved or changed identity")
        task = assert_current_task(request)
        if (((task.get("Spec") or {}).get("ContainerSpec") or {}).get("Image")
                == expected["TaskTemplate"]["ContainerSpec"]["Image"]):
            if fence is not None:
                request["upgradeFence"] = fence
            try:
                return run_probe(request, pins["probeImageId"], timeout=120, embedding_vectors=synthetic)
            except ValueError as error:
                if str(error) != "model probe job did not succeed: native model inference/GPU readiness proof failed":
                    raise
        time.sleep(5)
    raise RuntimeUpgradeError("runtime task did not become ready within the maintenance window")


def _embedding_compatible(before, after):
    if len(before) != len(after) or not before:
        raise RuntimeUpgradeError("synthetic embedding sample count changed")
    for old_vector, new_vector in zip(before, after, strict=True):
        if len(old_vector) != len(new_vector):
            raise RuntimeUpgradeError("embedding dimensions changed")
        cosine = math.fsum(a * b for a, b in zip(old_vector, new_vector, strict=True))
        cosine /= math.hypot(*old_vector) * math.hypot(*new_vector)
        if cosine < 0.999:
            raise RuntimeUpgradeError("embedding vectors no longer match the existing index")


def _write_attestation(state, journal, installed, catalog, budgets, stack, pins):
    active_path = state / "active.json"
    if read_protected_json(active_path)["applied"] != journal["applied"]:
        raise RuntimeUpgradeError("applied model configuration changed")
    pins_path = state / "image-pins.json"
    current = read_protected_json(pins_path)
    if current not in (journal["oldPins"], journal["newPins"]):
        raise RuntimeUpgradeError("protected image pins changed outside the transaction")
    if current != pins:
        atomic_private_json(pins_path, pins)
    publish(journal["applied"], installed, catalog, pins, stack, None,
            budgets=budgets, bundle_path=active_path, apply=True)
    bundle = read_protected_json(active_path)
    proof, _ = validate_bundle(bundle, installed, catalog, pins, budgets)
    if proof["generation"] != journal["generation"]:
        raise RuntimeUpgradeError("runtime update changed the applied model generation")


def _open_fences(api, lease, journal, installed, pins, stack, budgets):
    for record in journal["services"]:
        if record["oldImageId"] != record["newImageId"]:
            _probe_ready(api, lease, record, installed, pins, stack, budgets,
                         fence={"nonce": journal["nonce"], "closed": False})


def _finish(api, lease, path, journal, state, installed, catalog, budgets, stack, *, rollback):
    pins = journal["oldPins"] if rollback else journal["newPins"]
    for record in reversed(journal["services"]):
        _update(api, lease, record, rollback=rollback)
    for record in journal["services"]:
        _probe_ready(api, lease, record, installed, pins, stack, budgets)
    _write_attestation(state, journal, installed, catalog, budgets, stack, pins)
    _open_fences(api, lease, journal, installed, pins, stack, budgets)
    lease.verify_lock()
    transaction._remove_journal(path)


def _check_journal(journal, lease, installed, stack):
    if (journal.get("operationLock") != lease.metadata()
            or journal.get("phase") not in {"prepared", "committed"}
            or not re.fullmatch(r"[a-f0-9]{32}", str(journal.get("nonce")))
            or not isinstance(journal.get("services"), list) or len(journal["services"]) < 2):
        raise RuntimeUpgradeError("runtime upgrade journal is ambiguous")
    instances = set()
    for record in journal["services"]:
        model = record["model"]
        instance = model["instance"]
        policy = installed["instances"][instance]
        if (instance in instances or record["old"]["Name"] != stack + "_" + policy["service"]
                or model["node"] != policy["node"]
                or not re.fullmatch(r"[a-z0-9]{25}", record["id"])
                or not re.fullmatch(r"[a-z0-9]{25}", record["nodeId"])
                or not IMAGE.fullmatch(record["oldImageId"]) or not IMAGE.fullmatch(record["newImageId"])
                or record["oldImageId"] != journal["oldPins"]["instances"][instance]
                or record["newImageId"] != journal["newPins"]["instances"][instance]):
            raise RuntimeUpgradeError("runtime upgrade journal does not bind the exact service")
        instances.add(instance)


def _preflight(api, lease, profile, evidence, installed, pins, budgets, catalog):
    stack = profile["stack"]
    probe_image = inspect_one("image", profile["reconcileImages"]["llama-cpp-reconcile"]).get("Id")
    if not isinstance(probe_image, str) or not IMAGE.fullmatch(probe_image):
        raise RuntimeUpgradeError("target diagnostic image has no immutable ID")
    records, vectors, tested_images = [], {}, {}
    for model, service in _records(profile, api, evidence, installed, pins):
        lease.verify_lock()
        instance = model["instance"]
        request = current_request(model, installed, pins, stack, budgets)
        if request["routeService"] != installed["instances"][instance]["service"]:
            raise RuntimeUpgradeError("a promoted candidate is outside this baseline upgrade scope")
        before = evidence["runtimes"][instance]
        if request["taskId"] != before["taskId"] or request["imageId"] != before["imageId"]:
            raise RuntimeUpgradeError("runtime changed during preflight")
        spec = service["Spec"]
        previous = spec["TaskTemplate"]["ContainerSpec"]["Image"]
        target = target_image(profile, instance)
        request["upgradeImage"] = {
            "reference": target[1], "revision": catalog["runtime"]["commit"],
            "gfx": target[2],
            "archive": catalog["runtime"]["archiveSha256"], "previous": previous,
        }
        probe = run_probe(request, probe_image, timeout=90, embedding_vectors=model["role"] == "embedding")
        image = probe["upgradeImageId"]
        if tested_images.setdefault(target, image) != image:
            raise RuntimeUpgradeError("build image changed during native preflight")
        if "vectors" in probe:
            vectors[instance] = probe["vectors"]
        records.append({"model": model, "id": service["ID"], "nodeId": request["nodeId"], "old": spec,
                        "oldImageId": request["imageId"], "newImageId": image})
    if {row["model"]["role"] for row in records} != {"chat", "embedding"}:
        raise RuntimeUpgradeError("chat and embedding runtimes must be attested before switching")
    new_pins = copy.deepcopy(pins)
    new_pins["probeImageId"] = probe_image
    for instance in pins["instances"]:
        target = target_image(profile, instance)
        if target[0] != installed["instances"][instance]["node"] or target not in tested_images:
            raise RuntimeUpgradeError("each pinned runtime slot requires an attested target image")
        new_pins["instances"][instance] = tested_images[target]
    return records, vectors, new_pins


def _backup_journal(profile, journal):
    root = Path(profile["deployment"]["backupRoot"])
    info = root.lstat()
    if (not root.is_absolute() or any(p.is_symlink() for p in (root, *root.parents)) or info.st_uid != 0
            or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700):
        raise RuntimeUpgradeError("runtime backup root must be protected")
    directory = Path(tempfile.mkdtemp(prefix="llama-runtime-upgrade.", dir=root))
    backup = directory / "preimage.json"
    transaction._write(backup, journal)
    if transaction._read(backup) != journal:
        raise RuntimeUpgradeError("runtime preimage copy could not be verified")
    return backup


def apply(api, helpers, profile, repo):
    """Apply or recover one durable image-only model runtime transaction."""
    if ("llama-cpp" not in profile.get("components", []) or profile["inference"]["accelerator"] != "amd"
            or profile["deployment"]["sourcePath"] != str(repo)):
        raise RuntimeUpgradeError("runtime upgrade requires the configured AMD release")
    owner = operation_owner(api, profile)
    transaction._repo(str(repo))
    storage = profile["nodes"][owner].get("storage", {}).get("root", profile["storage"]["root"])
    state = Path(storage) / "ai-stand-data/models"
    stack = profile["stack"]
    path = state / "llama-runtime-upgrade-journal.json"
    catalog_path = repo / "reconciles/llama-cpp/model-catalog/catalog.lock.json"
    catalog = json.loads(catalog_path.read_bytes())
    with release_lock.operation_lock(api, helpers, state, runtime_upgrade=True) as lease, release_fences.local_fences(state=state):
        installed = read_protected_json(state / "instances.json")
        budgets_path = state / "budgets.json"
        budgets = read_protected_json(budgets_path) if budgets_path.exists() or budgets_path.is_symlink() else NO_MEMORY_BUDGET
        if path.exists() or path.is_symlink():
            journal = transaction._read(path)
            _check_journal(journal, lease, installed, stack)
            _finish(api, lease, path, journal, state, installed, catalog, budgets, stack,
                    rollback=journal["phase"] != "committed")
            return "recovered"

        # Docker CLI and Engine API differ on empty ServiceSpec fields. Use
        # the same Engine representation that the transaction verifies by CAS.
        evidence = release_evidence.collect_model_evidence(state, catalog_path, stack,
                                                           inspect_service=api.inspect_service)
        active_ids = {row["serviceId"] for row in evidence["runtimes"].values()}
        release_guard.ensure_quiescent(api, state, active_ids, profile["deployment"].get("quiesceServices", []))
        pins = read_protected_json(state / "image-pins.json")
        records, vectors, target_pins = _preflight(api, lease, profile, evidence, installed, pins, budgets, catalog)
        if pins == target_pins:
            return "unchanged"
        journal = {
            "version": 1, "phase": "prepared", "operationLock": lease.metadata(), "nonce": secrets.token_hex(16),
            "services": records, "oldPins": pins, "newPins": target_pins,
            "applied": read_protected_json(state / "active.json")["applied"], "generation": evidence["generation"],
        }
        backup = _backup_journal(profile, journal)
        transaction._write(path, journal)
        try:
            for record in records:
                if record["oldImageId"] == record["newImageId"]:
                    continue
                _probe_ready(api, lease, record, installed, pins, stack, budgets,
                             fence={"nonce": journal["nonce"], "closed": True})
                _update(api, lease, record, rollback=False)
                model = record["model"]
                synthetic = model["role"] == "embedding"
                proof = _probe_ready(api, lease, record, installed, target_pins, stack, budgets, synthetic=synthetic)
                if synthetic:
                    _embedding_compatible(vectors[model["instance"]], proof["vectors"])
            _write_attestation(state, journal, installed, catalog, budgets, stack, target_pins)
            # Authentik is queried directly before and after. The periodic
            # receipt cannot refresh while this operation holds its lock.
            after = release_evidence.collect_model_evidence(state, catalog_path, stack, require_fresh_receipt=False,
                                                            inspect_service=api.inspect_service)
            if after["active"] != evidence["active"] or {row["serviceId"] for row in after["runtimes"].values()} != active_ids:
                raise RuntimeUpgradeError("the post-upgrade model configuration or service IDs differ")
            lease.verify_lock()
            committed = {**journal, "phase": "committed"}
            transaction._write(backup.with_name("committed.json"), committed)
            transaction._write(path, committed)
            _open_fences(api, lease, journal, installed, target_pins, stack, budgets)
            transaction._remove_journal(path)
        except transaction.FinalizationUncertain:
            lease.preserve_pending()
            raise
        except Exception as error:
            saved = transaction._read(path)
            if saved["phase"] == "committed":
                lease.preserve_pending()
                raise RuntimeUpgradeError("committed upgrade requires journal recovery") from error
            try:
                _finish(api, lease, path, journal, state, installed, catalog, budgets, stack, rollback=True)
            except Exception as rollback_error:
                lease.preserve_pending()
                raise RuntimeUpgradeError("runtime rollback is pending; rerun the same scope") from rollback_error
            raise RuntimeUpgradeError("runtime upgrade failed and the previous images were re-attested") from error
        print(f"llama-cpp runtime preimage: {backup}", flush=True)
        return "upgraded"
