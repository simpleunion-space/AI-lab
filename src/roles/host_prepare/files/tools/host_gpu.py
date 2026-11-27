#!/usr/bin/env python3
"""Prepare the selected host GPU driver and its native Docker runtime."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from runtime.swarm import DeployError
from tools.host_maintenance import MaintenanceError, docker, installation_lock, load_profile

AMD_TOOLKIT = "https://repo.radeon.com/amd-container-toolkit/apt/"
AMD_INSTALLER = "https://repo.radeon.com/amdgpu-install/31.60/ubuntu/resolute/amdgpu-install_31.60.316000-1_all.deb"
AMD_INSTALLER_SHA256 = "aa11c1f098abc64a9da05c0ad6eaea523787a39780513a72baceb857fc123f10"
NVIDIA_REPO = "https://nvidia.github.io/libnvidia-container"
REBOOT_MARKER = Path("/var/lib/ai-stand/reboot-required")
DAEMON_CONFIG = Path("/etc/docker/daemon.json")


def command(*args: str, data: bytes | None = None, check: bool = True,
            capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(args, input=data, check=check, timeout=1800,
                          env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"),
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


def successful(*args: str) -> bool:
    return command(*args, check=False, capture=True).returncode == 0


def install_config(path: Path, data: bytes) -> bool:
    if path.is_symlink():
        raise MaintenanceError(f"configuration path is an unexpected symlink: {path}")
    if path.is_file() and path.read_bytes() == data:
        return False
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, prefix=".ai-stand-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    return True


def download(url: str) -> bytes:
    return command("curl", "--fail", "--show-error", "--silent", "--location",
                   "--proto", "=https", url, capture=True).stdout


def apt_keyring(url: str, path: Path) -> None:
    keyring = command("gpg", "--batch", "--dearmor", data=download(url), capture=True).stdout
    if not keyring:
        raise MaintenanceError(f"empty package repository keyring for {path.name}")
    install_config(path, keyring)


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def require_reboot(reason: str) -> None:
    install_config(REBOOT_MARKER, f"{boot_id()}\n{reason}\n".encode())
    raise MaintenanceError(reason + "; reboot the host and repeat the GPU preparation command")


def clear_previous_reboot_marker() -> None:
    if REBOOT_MARKER.is_symlink():
        raise MaintenanceError("host reboot marker is an unexpected symlink")
    if REBOOT_MARKER.exists():
        marker = REBOOT_MARKER.read_text(encoding="utf-8").partition("\n")[0]
        if marker == boot_id():
            raise MaintenanceError("host reboot is required before continuing GPU preparation")
        REBOOT_MARKER.unlink()


def configure_docker_runtime(runtime: str, binary: str) -> None:
    if DAEMON_CONFIG.is_symlink():
        raise MaintenanceError("Docker daemon configuration is an unexpected symlink")
    current = json.loads(DAEMON_CONFIG.read_bytes()) if DAEMON_CONFIG.is_file() else {}
    if not isinstance(current, dict):
        raise MaintenanceError("Docker daemon configuration must be an object")
    args = {"path": binary, "runtimeArgs": []}
    if current.get("runtimes") is None:
        current["runtimes"] = {}
    runtimes = current["runtimes"]
    if not isinstance(runtimes, dict):
        raise MaintenanceError("Docker runtime configuration must be an object")
    changed = False
    if runtimes.get(runtime) != args or current.get("default-runtime") != runtime:
        runtimes[runtime] = args
        current["default-runtime"] = runtime
        changed = install_config(DAEMON_CONFIG, (json.dumps(current, indent=2) + "\n").encode())
    result = docker("info", "--format", "{{.DefaultRuntime}}", check=False)
    if changed or result.returncode != 0 or result.stdout.decode().strip() != runtime:
        command("systemctl", "restart", "docker")
    if docker("info", "--format", "{{.DefaultRuntime}}").stdout.decode().strip() != runtime:
        raise MaintenanceError(f"Docker default runtime did not become {runtime}")


def amd_ready() -> bool:
    smi = shutil.which("amd-smi") or "/opt/rocm/bin/amd-smi"
    return (Path("/dev/kfd").exists() and Path("/dev/dri").is_dir()
            and os.access(smi, os.X_OK) and successful(smi, "static", "--asic", "--vram"))


def prepare_amd(os_version: str, gfx: str) -> None:
    if not re.fullmatch(r"gfx[0-9a-z]+", gfx):
        raise MaintenanceError("profile must specify the AMD ROCm gfx target")
    kernel = os.uname().release
    if int(kernel.split(".", 1)[0]) < 7:
        package = "linux-generic-hwe-24.04" if os_version == "24.04" else "linux-generic"
        if not successful("dpkg", "-s", package):
            command("apt-get", "install", "-y", package)
        require_reboot(f"{package} is required for AMD ROCm kernel 7.0 or newer")

    version = command("dpkg-query", "-W", "-f=${Version}", "amdgpu-install",
                      check=False, capture=True).stdout.decode()
    if not (version.startswith("31.60.") and "316000" in version):
        data = download(AMD_INSTALLER)
        if hashlib.sha256(data).hexdigest() != AMD_INSTALLER_SHA256:
            raise MaintenanceError("amdgpu-install package checksum mismatch")
        with TemporaryDirectory(prefix="ai-stand-amd-") as directory:
            installer = Path(directory) / "amdgpu-install.deb"
            installer.write_bytes(data)
            command("apt-get", "-o", "Dpkg::Options::=--force-confdef",
                    "-o", "Dpkg::Options::=--force-confold", "install", "-y", str(installer))
        command("apt-get", "update")
    if not amd_ready():
        command("apt-get", "install", "-y", f"linux-headers-{kernel}", check=False)
        command("modprobe", "amdgpu", check=False)
        if not amd_ready():
            require_reboot("AMD GPU devices are not ready after loading amdgpu")

    apt_keyring("https://stable.repo.amd.com/rocm/gpg/packages.gpg", Path("/etc/apt/keyrings/amdrocm.gpg"))
    install_config(Path("/etc/apt/sources.list.d/amdrocm-stable.sources"), b"""X-Repo-Id: amdrocm-stable
Types: deb
URIs: https://stable.repo.amd.com/rocm/core/packages/ubuntu2604/
Suites: stable
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/amdrocm.gpg
Enabled: yes
""")
    command("apt-get", "update")
    command("apt-get", "install", "-y", f"amdrocm10.1-{gfx}")
    format_packages = "${db:Status-Abbrev} ${binary:Package}\n"
    packages = command("dpkg-query", "-W", f"-f={format_packages}", "amdrocm*10.0*",
                       check=False, capture=True).stdout.decode().splitlines()
    retired = [row.split()[-1] for row in packages if row.startswith("ii ")]
    if retired:
        command("apt-get", "purge", "-y", *retired)
        command("apt-get", "autoremove", "-y")
    command("usermod", "-a", "-G", "render,video", "root")

    apt_keyring("https://repo.radeon.com/rocm/rocm.gpg.key", Path("/etc/apt/keyrings/rocm.gpg"))
    repo = f"deb [arch=amd64 signed-by=/etc/apt/keyrings/rocm.gpg] {AMD_TOOLKIT} resolute main\n"
    install_config(Path("/etc/apt/sources.list.d/amd-container-toolkit.list"), repo.encode())
    command("apt-get", "update")
    command("apt-get", "install", "-y", "amd-container-toolkit")
    if not shutil.which("amd-ctk"):
        raise MaintenanceError("AMD Container Toolkit command is unavailable")
    active_runtime = docker("info", "--format", "{{.DefaultRuntime}}", check=False).stdout.strip()
    if active_runtime != b"amd":
        if not successful("amd-ctk", "runtime", "configure", "--runtime=docker", "--set-as-default"):
            if not successful("amd-ctk", "runtime", "configure", "--runtime=docker"):
                command("amd-ctk", "runtime", "configure")
    configure_docker_runtime("amd", "amd-container-runtime")
    command("amd-ctk", "gpu", "list", capture=True)


def prepare_nvidia() -> None:
    if not shutil.which("nvidia-smi") or not successful("nvidia-smi"):
        command("apt-get", "install", "-y", f"linux-headers-{os.uname().release}", "ubuntu-drivers-common")
        command("ubuntu-drivers", "install", "--gpgpu")
        if not shutil.which("nvidia-smi") or not successful("nvidia-smi"):
            require_reboot("NVIDIA driver installation completed but nvidia-smi is not ready")
    keyring = Path("/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg")
    apt_keyring(f"{NVIDIA_REPO}/gpgkey", keyring)
    repo = download(f"{NVIDIA_REPO}/stable/deb/nvidia-container-toolkit.list").decode()
    repo = repo.replace("deb https://", f"deb [signed-by={keyring}] https://")
    install_config(Path("/etc/apt/sources.list.d/nvidia-container-toolkit.list"), repo.encode())
    command("apt-get", "update")
    command("apt-get", "install", "-y", "nvidia-container-toolkit")
    if not successful("nvidia-ctk", "runtime", "configure", "--runtime=docker", "--set-as-default"):
        command("nvidia-ctk", "runtime", "configure", "--runtime=docker")
    configure_docker_runtime("nvidia", "nvidia-container-runtime")


def select_accelerator(selected: str) -> str:
    if selected not in {"auto", "cpu", "amd", "nvidia"}:
        raise MaintenanceError("invalid accelerator selection")
    if shutil.which("lspci"):
        pci = command("lspci", "-nn", capture=True).stdout.decode()
        devices = "\n".join(line for line in pci.splitlines()
                            if re.search(r"VGA|3D|Display|Processing accelerators", line, re.I))
        vendors = {name for name, regex in (("amd", r"AMD|Advanced Micro Devices|ATI"), ("nvidia", "NVIDIA"))
                   if re.search(regex, devices, re.I)}
        if selected in {"amd", "nvidia"} and selected not in vendors:
            raise MaintenanceError(f"profile requires {selected} but its GPU is not visible")
        if selected == "auto" and len(vendors) > 1:
            raise MaintenanceError("multiple GPU vendors detected; set the profile accelerator explicitly")
        if selected == "auto":
            selected = next(iter(vendors), "cpu")
    elif selected == "auto":
        selected = "cpu"
    return selected


def prepare(profile: dict, node: str) -> str:
    version = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    os_version = version.get("VERSION_ID", "").strip('"')
    if (version.get("ID", "").strip('"') != "ubuntu" or os_version not in {"24.04", "26.04"}
            or command("dpkg", "--print-architecture", capture=True).stdout.strip() != b"amd64"):
        raise MaintenanceError("GPU preparation requires Ubuntu 24.04 or 26.04 on linux/amd64")
    clear_previous_reboot_marker()
    if node not in profile["nodes"]:
        raise MaintenanceError("GPU preparation host is absent from inventory")
    gpu = profile["nodes"][node].get("gpu", {})
    selected = select_accelerator(gpu.get("accelerator", profile["inference"]["accelerator"]))
    if selected == "amd":
        prepare_amd(os_version, gpu.get("architecture", ""))
    if selected == "nvidia":
        prepare_nvidia()
    return selected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare",))
    parser.add_argument("--installation", required=True)
    parser.add_argument("--node-name", required=True)
    args = parser.parse_args()
    try:
        profile = load_profile(ROOT, args.installation)
        with installation_lock(wait=120):
            print(f"GPU runtime ready for {prepare(profile, args.node_name)}")
    except (DeployError, MaintenanceError) as error:
        print(f"[ai-stand-gpu] {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f"[ai-stand-gpu] failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
