#!/usr/bin/env python3
"""Run a route snapshot on the node that owns the Gateway bind mount."""
from __future__ import annotations

import re
from pathlib import Path

from withdrawal_remote_job import run
from withdrawal_remote_owner_task import FILES

IMAGE = re.compile(r'^sha256:[a-f0-9]{64}$')
NODE = re.compile(r'^[a-z0-9]{25}$')


def run_remote_route_snapshot(stack, image_id, node_id, record, gateway_config, timeout=90):
    path = Path(gateway_config)
    if (not isinstance(stack, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', stack)
            or not isinstance(image_id, str) or not IMAGE.fullmatch(image_id)
            or not isinstance(node_id, str) or not NODE.fullmatch(node_id)
            or not isinstance(record, dict) or not path.is_absolute() or '..' in path.parts
            or ',' in str(path) or type(timeout) is not int or not 30 <= timeout <= 900):
        raise ValueError('invalid remote route snapshot parameters')
    result = run(
        node_id, image_id,
        'reconciles/llama-cpp/model-catalog/withdrawal_remote_route_task.py',
        FILES,
        {'stack': stack, 'record': record, 'gatewayConfig': str(path), 'expectedNodeId': node_id},
        [('/var/run/docker.sock', '/var/run/docker.sock', False),
         (str(path), str(path), True)], timeout=timeout)
    snapshot = result.get('snapshot') if isinstance(result, dict) else None
    remote_job = result.get('remoteJob') if isinstance(result, dict) else None
    if (set(result) != {'version', 'nonce', 'snapshot', 'remoteJob'} or result.get('version') != 1
            or not isinstance(remote_job, dict) or remote_job.get('nodeId') != node_id
            or not re.fullmatch(r'[a-z0-9]{25}', str(remote_job.get('serviceId', '')))
            or not re.fullmatch(r'[a-f0-9]{64}', str(remote_job.get('containerId', '')))
            or remote_job.get('imageId') != image_id
            or not isinstance(snapshot, dict) or snapshot.get('gatewayNodeId') != node_id
            or snapshot.get('targetGeneration') != record.get('targetGeneration')
            or not isinstance(snapshot.get('gatewayConfigSha256'), str)
            or not re.fullmatch(r'[a-f0-9]{64}', snapshot['gatewayConfigSha256'])):
        raise ValueError('remote route snapshot is not bound to the requested Gateway node')
    return snapshot
