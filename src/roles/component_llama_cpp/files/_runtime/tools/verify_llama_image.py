"""Offline probe for a newly built native llama.cpp image."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def provenance(commit: str, digest: str, accelerator: str, gfx: str, rocm: str, tag: str) -> None:
    metadata = json.loads(Path("/opt/llamacpp-build.json").read_text())
    expected = dict(commit=commit, archiveSha256=digest, accelerator=accelerator, gfx=gfx, nativeTag=tag)
    if any(metadata.get(key) != value for key, value in expected.items()):
        raise SystemExit("native llama.cpp provenance mismatch")
    if accelerator != "amd":
        return
    if metadata.get("rocmVersion") != rocm:
        raise SystemExit("ROCm release mismatch")
    output = subprocess.run(["/opt/rocm/llvm/bin/llvm-readobj", "--offloading", "/opt/llamacpp/bin/libggml-hip.so"],
                            check=True, capture_output=True, text=True, timeout=60).stdout
    bundles = re.findall(r"(?m)^hip-amdgcn-amd-amdhsa--(gfx[0-9a-f]+)(?::[^\t ]+)?\s+file://[^\n]*#offset=\d+&size=([1-9]\d*)$", output)
    if not bundles or {architecture for architecture, _ in bundles} != {gfx}:
        raise SystemExit("native HIP code bundles do not match the required architecture")


def verify_runtime_cli() -> None:
    spec = importlib.util.spec_from_file_location("native_runtime", "/usr/local/lib/llamacpp/runtime.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    for role in ("chat", "embedding"):
        environment = dict(os.environ, LLAMACPP_ROLE=role, LLAMACPP_MODEL_ID="build-cli-probe",
                           LLAMACPP_MODEL_SHA256="0" * 64)
        config = module.Config.read(environment)
        projector = Path("/models/cli-projector.gguf") if role == "chat" else None
        command = module.command(config, Path("/models/cli-probe.gguf"), projector)
        subprocess.run([*command, "--help"], check=True, capture_output=True, timeout=60)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        verify_runtime_cli()
    else:
        provenance(*sys.argv[1:])
