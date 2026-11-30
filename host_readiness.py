#!/usr/bin/env python3
"""Conservative repairs for known first-boot Ubuntu 24.04 host issues."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable

import yaml


KNOWN_CONTABO_BOOTCMD = [
    "sed 's/#PermitRootLogin .*/PermitRootLogin yes/' -i /etc/ssh/sshd_config",
    "grep PermitRootLogin /etc/ssh/sshd_config || echo PermitRootLogin yes >> /etc/ssh/sshd_config",
    "pkill -HUP sshd",
]
NETPLAN_FRAGMENT = Path("/etc/netplan/99-kennet-network-readiness.yaml")


def repair_known_cloud_init_bootcmd(
    *,
    cloud_cfg: Path = Path("/etc/cloud/cloud.cfg"),
    user_data: Path = Path("/var/lib/cloud/instance/user-data.txt"),
    status_file: Path = Path("/var/lib/cloud/data/status.json"),
    runner: Callable = subprocess.run,
) -> str:
    """Skip only Contabo's known failing SSH bootcmd after verifying its effect.

    The provider command sets PermitRootLogin and then HUPs sshd before sshd is
    reliably running. Do not alter unknown cloud-init scripts or other errors.
    """
    if not (cloud_cfg.is_file() and user_data.is_file() and status_file.is_file()):
        return "cloud-init: no provider bootcmd repair needed."
    try:
        source = yaml.safe_load(user_data.read_text(encoding="utf-8"))
        config = yaml.safe_load(cloud_cfg.read_text(encoding="utf-8"))
        status = json.loads(status_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return f"cloud-init: left unchanged because its configuration could not be read ({exc})."

    if not isinstance(source, dict) or source.get("bootcmd") != KNOWN_CONTABO_BOOTCMD:
        return "cloud-init: no matching provider bootcmd; left unchanged."
    modules = config.get("cloud_init_modules", []) if isinstance(config, dict) else []
    if "bootcmd" not in modules:
        return "cloud-init: provider bootcmd is already disabled."

    init_status = status.get("v1", {}).get("init", {})
    errors = init_status.get("errors", [])
    if not errors or not all("bootcmd" in str(error).lower() for error in errors):
        return "cloud-init: no isolated known bootcmd failure; left unchanged."

    ssh_test = runner(["sshd", "-t"], capture_output=True, text=True,
                      check=False, timeout=10)
    ssh_config = runner(["sshd", "-T"], capture_output=True, text=True,
                        check=False, timeout=10)
    if ssh_test.returncode != 0 or ssh_config.returncode != 0 or not re.search(
            r"(?im)^permitrootlogin\s+yes\s*$", ssh_config.stdout):
        return "cloud-init: SSH settings do not match the provider command; left unchanged."
    cfg_original = cloud_cfg.read_bytes()
    status_original = status_file.read_bytes()
    cfg_backup = cloud_cfg.with_name(cloud_cfg.name + ".kennet-backup")
    status_backup = status_file.with_name(status_file.name + ".kennet-backup")
    try:
        updated_cfg = _remove_cloud_init_bootcmd(cfg_original.decode("utf-8"))
        if updated_cfg is None:
            return "cloud-init: module list could not be safely edited; left unchanged."
        if not cfg_backup.exists():
            shutil.copy2(cloud_cfg, cfg_backup)
        if not status_backup.exists():
            shutil.copy2(status_file, status_backup)

        init_status["errors"] = []
        recoverable = init_status.get("recoverable_errors", {})
        warnings = recoverable.get("WARNING", []) if isinstance(recoverable, dict) else []
        if warnings:
            filtered = [warning for warning in warnings if "bootcmd" not in str(warning).lower()]
            if filtered:
                recoverable["WARNING"] = filtered
            else:
                recoverable.pop("WARNING", None)
        _atomic_write(cloud_cfg, updated_cfg.encode("utf-8"))
        _atomic_write(status_file, (json.dumps(status, indent=2) + "\n").encode("utf-8"))

        reset = runner(["systemctl", "reset-failed", "cloud-init.service"],
                       capture_output=True, text=True, check=False, timeout=15)
        if reset.returncode != 0:
            raise RuntimeError("cloud-init failed state could not be cleared")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
        _atomic_write(cloud_cfg, cfg_original)
        _atomic_write(status_file, status_original)
        return f"cloud-init: automatic repair failed and configuration was rolled back ({exc})."

    return "cloud-init: disabled the verified provider-only failing bootcmd without rerunning first-boot tasks."


def _remove_cloud_init_bootcmd(content: str) -> str | None:
    lines = content.splitlines(keepends=True)
    start = next((i for i, line in enumerate(lines)
                  if line.strip() == "cloud_init_modules:"), None)
    if start is None:
        return None
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and not line.lstrip().startswith("#") and not line[0].isspace():
            break
        end += 1
    matches = [i for i in range(start + 1, end) if lines[i].strip() == "- bootcmd"]
    if len(matches) != 1:
        return None
    del lines[matches[0]]
    return "".join(lines)


def _atomic_write(path: Path, data: bytes) -> None:
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def repair_static_ipv6_wait_online(
    *,
    netplan_fragment: Path = NETPLAN_FRAGMENT,
    runner: Callable = subprocess.run,
) -> str:
    """Disable unused IPv6 RA only for a stuck, fully static networkd link."""
    try:
        state = runner(["networkctl", "status", "--no-pager"], capture_output=True,
                       text=True, check=False, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"networkd: status check failed ({exc})."
    if state.returncode != 0:
        return "networkd: link status unavailable; left unchanged."
    status_text = state.stdout
    if not re.search(r"State:\s+routable \(configuring\)", status_text, re.I):
        return "networkd: no stuck routable interface; no change needed."

    try:
        config_result = runner(["netplan", "get"], capture_output=True, text=True,
                               check=False, timeout=10)
        if config_result.returncode != 0:
            return "networkd: merged Netplan configuration unavailable; left unchanged."
        config = yaml.safe_load(config_result.stdout) or {}
    except (OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
        return f"networkd: Netplan configuration could not be read ({exc})."

    network = config.get("network", {}) if isinstance(config, dict) else {}
    if network.get("renderer", "networkd") != "networkd":
        return "networkd: another network renderer is configured; left unchanged."
    candidate = _static_ipv6_ra_candidate(network.get("ethernets", {}), status_text)
    if not candidate:
        return "networkd: no fully static IPv6 interface suitable for this repair."
    if netplan_fragment.exists():
        try:
            existing = yaml.safe_load(netplan_fragment.read_text(encoding="utf-8")) or {}
            entries = existing.get("network", {}).get("ethernets", {})
            if entries.get(candidate, {}).get("accept-ra") is False:
                return "networkd: static IPv6 RA setting is already applied."
        except (OSError, yaml.YAMLError):
            return "networkd: readiness fragment exists but is not recognized; left unchanged."
        return "networkd: readiness fragment has another configuration; left unchanged."

    fragment = yaml.safe_dump({"network": {"version": 2,
                                           "ethernets": {candidate: {"accept-ra": False}}}},
                              sort_keys=False)
    try:
        netplan_fragment.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(netplan_fragment, fragment.encode("utf-8"))
        generated = runner(["netplan", "generate"], capture_output=True, text=True,
                           check=False, timeout=30)
        if generated.returncode != 0:
            raise RuntimeError("netplan generate failed")
        applied = runner(["netplan", "apply"], capture_output=True, text=True,
                         check=False, timeout=45)
        if applied.returncode != 0:
            raise RuntimeError("netplan apply failed")
        runner(["systemctl", "reset-failed", "systemd-networkd-wait-online.service"],
               capture_output=True, text=True, check=False, timeout=15)
        started = runner(["systemctl", "start", "systemd-networkd-wait-online.service"],
                         capture_output=True, text=True, check=False, timeout=45)
        active = runner(["systemctl", "is-active", "--quiet",
                         "systemd-networkd-wait-online.service"], capture_output=True,
                        text=True, check=False, timeout=10)
        if started.returncode != 0 or active.returncode != 0:
            raise RuntimeError("networkd wait-online did not become active")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        netplan_fragment.unlink(missing_ok=True)
        runner(["netplan", "generate"], capture_output=True, text=True,
               check=False, timeout=30)
        runner(["netplan", "apply"], capture_output=True, text=True,
               check=False, timeout=45)
        return f"networkd: attempted repair failed and Netplan change was rolled back ({exc})."
    return f"networkd: disabled unused IPv6 RA on static interface {candidate}; wait-online is active."


def _static_ipv6_ra_candidate(interfaces: object, status_text: str) -> str | None:
    if not isinstance(interfaces, dict):
        return None
    for interface_id, settings in interfaces.items():
        if not isinstance(settings, dict) or settings.get("accept-ra") is not None:
            continue
        if settings.get("dhcp6") is True:
            continue
        addresses = settings.get("addresses", [])
        has_global_static_v6 = False
        for value in addresses if isinstance(addresses, list) else []:
            try:
                address = ipaddress.ip_interface(str(value)).ip
                has_global_static_v6 |= address.version == 6 and address.is_global
            except ValueError:
                continue
        routes = settings.get("routes", [])
        has_static_default_v6 = False
        for route in routes if isinstance(routes, list) else []:
            if not isinstance(route, dict) or route.get("to") not in {"default", "::/0"}:
                continue
            try:
                has_static_default_v6 |= ipaddress.ip_address(str(route.get("via"))).version == 6
            except ValueError:
                continue
        dns = settings.get("nameservers", {}).get("addresses", [])
        if not (has_global_static_v6 and has_static_default_v6 and dns):
            continue
        link_name = str(settings.get("set-name", interface_id))
        block = _networkctl_link_block(status_text, link_name)
        if block and re.search(r"State:\s+routable \(configuring\)", block, re.I):
            return str(interface_id)
    return None


def _networkctl_link_block(output: str, name: str) -> str:
    lines = output.splitlines()
    start = next((i for i, line in enumerate(lines)
                  if re.search(rf"\b{re.escape(name)}\b", line) and
                  (line.lstrip().startswith("●") or re.match(r"\s*\d+:\s*", line))), None)
    if start is None:
        return ""
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].lstrip().startswith("●") or re.match(r"\s*\d+:\s*", lines[i])), len(lines))
    return "\n".join(lines[start:end])


def wait_for_first_boot_tasks(
    *,
    runner: Callable = subprocess.run,
    timeout: int = 900,
    interval: float = 3,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] = print,
) -> list[str]:
    """Wait for cloud-init and unattended package jobs before panel provisioning."""
    messages: list[str] = []
    deadline = clock() + timeout
    last_report = -15.0
    cloud_state = "unknown"
    try:
        cloud_probe = runner(["cloud-init", "status"], capture_output=True, text=True,
                             check=False, timeout=10)
    except FileNotFoundError:
        messages.append("cloud-init: command not installed; continuing.")
        cloud_probe = None
    if cloud_probe is not None:
        while True:
            raw_status = (cloud_probe.stdout or "").strip()
            match = re.search(r"(?im)^status:\s*(running|done|error|disabled|degraded)\b", raw_status)
            cloud_state = match.group(1).lower() if match else "unknown"
            if cloud_state != "running":
                messages.append(f"cloud-init: status is {cloud_state}.")
                if raw_status and cloud_state in {"error", "degraded", "unknown"}:
                    messages.extend(f"cloud-init detail: {line}" for line in raw_status.splitlines())
                break
            now = clock()
            if now >= deadline:
                raise RuntimeError("cloud-init is still running; review its status and rerun setup")
            if now - last_report >= 15:
                progress(f"Waiting for cloud-init to finish ({int(now - (deadline - timeout))}s elapsed; status: running)...")
                last_report = now
            sleep(min(interval, max(0.0, deadline - now)))
            try:
                cloud_probe = runner(["cloud-init", "status"], capture_output=True, text=True,
                                     check=False, timeout=10)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("cloud-init status check timed out; rerun setup after reviewing system logs") from exc

    last_report = -15.0
    while True:
        processes = runner(["ps", "-eo", "pid=,args="], capture_output=True,
                           text=True, check=False, timeout=10)
        if processes.returncode != 0:
            raise RuntimeError("Cannot inspect running package tasks; rerun setup after checking system tools")
        busy = _package_manager_processes(processes.stdout)
        if not busy:
            messages.append("APT/dpkg: no competing package task is running.")
            return messages
        now = clock()
        if now >= deadline:
            pids = ", ".join(pid for pid, _ in busy)
            raise RuntimeError(f"Package manager is still busy (PID {pids}); wait for Ubuntu updates, then rerun setup")
        if now - last_report >= 30:
            pids = ", ".join(f"PID {pid} ({command})" for pid, command in busy)
            progress(f"Waiting for Ubuntu package updates before KEN-NET setup ({int(now - (deadline - timeout))}s elapsed): {pids}")
            last_report = now
        sleep(min(interval, max(0.0, deadline - now)))


def _package_manager_processes(output: str) -> list[tuple[str, str]]:
    pattern = re.compile(r"(?:^|[/\s])(?:apt-get|apt|dpkg|apt\.systemd\.daily|unattended-upgrade)(?:\s|$)")
    processes: list[tuple[str, str]] = []
    for line in output.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and pattern.search(parts[1]):
            processes.append((parts[0], parts[1]))
    return processes


def prepare_host_readiness() -> list[str]:
    """Run narrowly scoped, idempotent OS readiness repairs before provisioning."""
    messages = wait_for_first_boot_tasks()
    network = repair_static_ipv6_wait_online()
    cloud = repair_known_cloud_init_bootcmd()
    return [*messages, network, cloud]
