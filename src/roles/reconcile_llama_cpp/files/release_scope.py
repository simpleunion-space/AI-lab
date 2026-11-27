"""Scoped Swarm publication of llama reconcile with native no-change proofs."""
from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
import re
import sys
from urllib.parse import quote

# The source is bind-mounted as an immutable release on both nodes.
sys.dont_write_bytecode = True

import release_lock
import release_service
import release_transaction
from remote_boundary_client import RemoteBoundary
import release_evidence
import release_fences
import release_guard
import release_openwebui_boundary
import release_remote_boundary
from release_tree import tree_hash
from desired import read_protected_json
from inventory_topology import operation_owner
from publish_ready import model_lock, publish


class ScopeError(RuntimeError):
    pass


@contextmanager
def _tenant_snapshot(profile: dict, repo: Path, manager: str, ssh: str):
    tenant_alias = profile.get('owners', {}).get('openclaw')
    tenant = profile.get('nodes', {}).get(tenant_alias)
    if not isinstance(tenant, dict):
        raise ScopeError('the service inventory must designate the tenant data owner')
    storage = Path(tenant.get('storage', {}).get('root', profile['storage']['root']))
    if tenant_alias == manager:
        control = storage / 'ai-stand-data/openclaw-tenants'
        with model_lock(Path('/run/lock/ai-stand-openclaw-cycle.lock')), model_lock(control / '.owner-write.lock'):
            yield lambda: release_remote_boundary.snapshot(storage, repo=repo)
    else:
        with RemoteBoundary(host=tenant['hostname'], user=tenant['sshUser'], repo=str(repo),
                            storage=str(storage), ssh=ssh) as remote:
            yield remote.snapshot


def _model_probe(repo: Path, state: Path, stack: str, expected_generation: str) -> None:
    profile = read_protected_json(state / 'instances.json')
    active = read_protected_json(state / 'active.json')
    pins = read_protected_json(state / 'image-pins.json')
    budgets_path = state / 'budgets.json'
    budgets = read_protected_json(budgets_path) if budgets_path.exists() or budgets_path.is_symlink() else None
    catalog = json.loads((repo / 'reconciles/llama-cpp/model-catalog/catalog.lock.json').read_bytes())
    result = publish(active['applied'], profile, catalog, pins, stack, None, budgets=budgets,
                     bundle_path=state / 'active.json', verify=True)
    if (result.get('action') != 'verified' or result.get('generation') != expected_generation
            or type(result.get('count')) is not int or result['count'] < 2):
        raise ScopeError('chat and embedding native probes did not both pass')


def apply(api, helpers, profile: dict, repo: Path, *, ssh: str = 'ssh') -> str:
    """Switch only the reconcile source after proving exact model/index state.

    The caller must run as root on the local Swarm manager and verify that the
    profile's nodes and component selection are valid before entering here.
    The scope never deploys, stops, or updates a model runtime or an index.
    """
    if (profile.get('stack') != 'ai-stand' or 'llama-cpp' not in profile.get('components', [])
            or 'openwebui' not in profile.get('components', []) or 'openclaw' not in profile.get('components', [])
            or 'llama-cpp-reconcile' not in profile.get('reconciles', [])):
        raise ScopeError('model release requires the selected models and consumers')
    repo = Path(repo)
    release_transaction._repo(str(repo))
    if profile.get('deployment', {}).get('sourcePath') != str(repo):
        raise ScopeError('model release source differs from profile')
    model_owner = operation_owner(api, profile)
    owner = profile['nodes'][model_owner]
    storage = Path(owner.get('storage', {}).get('root', profile['storage']['root']))
    state = storage / 'ai-stand-data/models'
    if profile.get('owners', {}).get('openwebui') != model_owner:
        raise ScopeError('model release requires Open WebUI and the model data owner to share their validated storage boundary')
    stack = profile['stack']
    catalog_path = repo / 'reconciles/llama-cpp/model-catalog/catalog.lock.json'
    current = api.inspect_service(stack + '_llama-cpp-reconcile')
    image = (((current or {}).get('Spec') or {}).get('TaskTemplate') or {}).get('ContainerSpec', {}).get('Image')
    if not isinstance(image, str) or not image:
        raise ScopeError('existing reconcile image is unavailable')
    image_data = api.request('GET', '/images/' + quote(image, safe='') + '/json')
    image_id = image_data.get('Id') if isinstance(image_data, dict) else None
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', str(image_id)):
        raise ScopeError('existing reconcile image ID is unavailable')
    with release_lock.operation_lock(api, helpers, state) as lease:
        with _tenant_snapshot(profile, repo, model_owner, ssh) as snapshot:
            local_hash = tree_hash(repo)
            latest = {}
            def validate_release(source):
                if source != str(repo) or tree_hash(repo) != local_hash:
                    raise ScopeError('local release tree changed')
                if snapshot()['releaseSha256'] != local_hash:
                    raise ScopeError('tenant-node release tree differs')
            def fences():
                return release_fences.local_fences(state=state)
            def observe():
                lease.verify_lock()
                remote_state = snapshot()
                if remote_state['releaseSha256'] != local_hash:
                    raise ScopeError('tenant-node release tree changed')
                models = release_evidence.collect_model_evidence(state, catalog_path, stack)
                rows = models['active']['inference']
                defaults = [row for row in rows if row.get('default') is True]
                if sorted(row.get('role') for row in defaults) != ['chat', 'embedding']:
                    raise ScopeError('exactly one current chat and embedding default are required')
                active_ids = {item['serviceId'] for item in models['runtimes'].values()}
                release_guard.ensure_quiescent(api, state, active_ids,
                                                profile.get('deployment', {}).get('quiesceServices', []))
                embedding = next(row['id'] for row in defaults if row['role'] == 'embedding')
                # This operation changes only the reconcile source. Open WebUI
                # currently leaves RAG_EMBEDDING_MODEL unset, so preserve and
                # compare its live setting and Chroma inode without claiming
                # that its effective embedding model has been verified.
                webui = release_openwebui_boundary.snapshot(
                    storage, stack, embedding, allow_unconfigured_model=True)
                value = {**models, 'indexes': {'openclaw': remote_state['tenants'], 'openwebui': webui},
                         'candidates': [], 'transitions': []}
                latest['generation'] = models['generation']
                return value
            def wait(expected):
                release_service.wait_spec(api, expected, image_id=image_id)
            def stage():
                lease.verify_lock()
                with fences():
                    before = observe()
                    _model_probe(repo, state, stack, before['generation'])
                    if observe() != before:
                        raise ScopeError('runtime or index binding changed during pre-release model probes')
                proof = release_evidence.run_unchanged_stage(repo, storage, state, stack, latest['generation'])
                with fences():
                    after = observe()
                    _model_probe(repo, state, stack, after['generation'])
                    if observe() != after:
                        raise ScopeError('runtime or index binding changed during post-release model probes')
                lease.verify_lock()
                return proof
            try:
                wait(current['Spec'])
                result = release_transaction.apply(api, release=str(repo), state_dir=state, fences=fences,
                    observe=observe, wait=wait, stage_unchanged=stage, validate_release=validate_release,
                    operation_lock=lease.metadata(), verify_lock=lease.verify_lock, preserve_lock=lease.preserve_pending)
                if result == 'unchanged':
                    with fences():
                        before = observe()
                    stage()
                    with fences():
                        if observe() != before:
                            raise ScopeError('runtime or index binding changed during repeat verification')
                return result
            except Exception as error:
                if (state / 'llama-release-journal.json').exists():
                    lease.preserve_pending()
                raise ScopeError('model reconcile release failed; protected state retained') from error
