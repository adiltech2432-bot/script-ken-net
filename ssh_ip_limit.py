#!/usr/bin/env python3
"""PAM hook that caps simultaneous distinct source IPs for managed SSH users.

The account hook reserves an IP under an inter-process lock. This closes the
authentication race where two new source IPs could both observe the same free
slot. Established sshd sockets are inspected directly so non-PTY/tunnel logins
are counted even though they do not appear in ``who``.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

try:  # Linux production lock.
    import fcntl
except ImportError:  # pragma: no cover - exercised on Windows development hosts.
    fcntl = None
    import msvcrt

try:
    import pwd
except ImportError:  # pragma: no cover - Linux-only process ownership lookup.
    pwd = None

STATE = Path("/etc/kennet-panel/services.json")
PENDING = Path("/run/kennet-ssh-ip-limit.json")
LOCK = Path("/run/kennet-ssh-ip-limit.lock")
RESERVATION_TTL = 90
SS_TIMEOUT_SECONDS = 3
_PID_RE = re.compile(r"\bpid=(\d+)")


@contextlib.contextmanager
def _exclusive_lock(path: Path):
    """Serialize check-and-reserve operations across PAM processes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        else:  # pragma: no cover - Windows-only test support.
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _normalize_ip(value: str) -> str:
    address = ipaddress.ip_address(str(value).strip())
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.compressed


def _peer_ip(endpoint: str) -> str | None:
    """Extract an IP address from an ss ``address:port`` field."""
    if endpoint.startswith("["):
        closing = endpoint.find("]")
        if closing < 0:
            return None
        value = endpoint[1:closing]
    else:
        value, separator, _port = endpoint.rpartition(":")
        if not separator:
            return None
    try:
        return _normalize_ip(value)
    except ValueError:
        return None


def _active_ips_from_ss(
    output: str,
    username: str,
    process_owner_lookup: Callable[[int], str | None],
) -> set[str]:
    """Return distinct peer IPs for established sshd sockets owned by user."""
    active: set[str] = set()
    for line in output.splitlines():
        fields = line.split()
        # ss -Htnp: Recv-Q Send-Q Local Endpoint Peer Endpoint Process Info
        if len(fields) < 5 or "sshd" not in fields[-1]:
            continue
        peer = _peer_ip(fields[3])
        if peer is None:
            continue
        pids = {int(pid) for pid in _PID_RE.findall(fields[-1])}
        if any(process_owner_lookup(pid) == username for pid in pids):
            active.add(peer)
    return active


def _process_username(pid: int) -> str | None:
    """Resolve the effective uid of an sshd session process via /proc."""
    if pwd is None:
        return None
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
        uid_line = next(row for row in status.splitlines() if row.startswith("Uid:"))
        uid = int(uid_line.split()[2])  # effective uid
        return pwd.getpwuid(uid).pw_name
    except (OSError, StopIteration, ValueError, KeyError):
        return None


def _active_remote_ips(username: str) -> set[str]:
    """Inspect authenticated SSH sessions, including no-PTY tunnel sessions."""
    result = subprocess.run(
        ["ss", "-Htnp", "state", "established"],
        capture_output=True,
        text=True,
        check=False,
        timeout=SS_TIMEOUT_SECONDS,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Could not inspect active SSH sockets")
    return _active_ips_from_ss(result.stdout, username, _process_username)


def _atomic_json(path: Path, data: dict) -> None:
    """Replace state atomically so a crash cannot leave partial JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _load_pending(path: Path) -> dict[str, dict[str, float]]:
    if not path.exists():
        return {}
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Invalid pending SSH IP reservation state")
    clean: dict[str, dict[str, float]] = {}
    for account, reservations in value.items():
        if not isinstance(account, str) or not isinstance(reservations, dict):
            raise ValueError("Invalid pending SSH IP reservation entry")
        clean[account] = {}
        for remote, expires_at in reservations.items():
            clean[account][_normalize_ip(remote)] = float(expires_at)
    return clean


def allowed(
    username: str,
    remote: str,
    *,
    state_path: Path | str | None = None,
    pending_path: Path | str | None = None,
    lock_path: Path | str | None = None,
    active_ip_lookup: Callable[[str], set[str]] | None = None,
    now: float | None = None,
) -> bool:
    """Check and reserve a distinct source IP for a managed SSH account.

    Unmanaged, unlimited, and non-SSH accounts bypass this guard. If the panel
    state cannot be read, preserve the established fail-open behavior so a
    broken panel state file cannot lock out administrators. Once a managed
    limit is known, failures in enforcement fail closed for that account.
    """
    state_file = Path(state_path) if state_path is not None else STATE
    pending_file = Path(pending_path) if pending_path is not None else PENDING
    lock_file = Path(lock_path) if lock_path is not None else LOCK
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        account = state.get("accounts", {}).get(username, {})
        if str(account.get("protocol", "")).casefold() != "ssh":
            return True
        limit = int(account.get("max_ips", 0) or 0)
    except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
        return True

    if limit <= 0:
        return True
    try:
        source_ip = _normalize_ip(remote)
    except ValueError:
        return False

    current_time = time.time() if now is None else float(now)
    active_lookup = active_ip_lookup or _active_remote_ips
    try:
        with _exclusive_lock(lock_file):
            active = {_normalize_ip(ip) for ip in active_lookup(username)}
            pending = _load_pending(pending_file)
            reservations = pending.setdefault(username, {})
            reservations = {
                ip: expires_at for ip, expires_at in reservations.items()
                if expires_at > current_time and ip not in active
            }
            pending[username] = reservations
            occupied = active | set(reservations)

            if source_ip in occupied:
                # A retry from an already-counted public IP does not consume a
                # second slot. Refresh the short-lived reservation only when
                # the authenticated SSH socket is not visible yet.
                if source_ip not in active:
                    reservations[source_ip] = current_time + RESERVATION_TTL
                    pending[username] = reservations
                    _atomic_json(pending_file, pending)
                elif not reservations:
                    pending.pop(username, None)
                    _atomic_json(pending_file, pending)
                return True

            if len(occupied) >= limit:
                # Persist pruning so expired/active reservations do not linger.
                if pending.get(username) != reservations:
                    pending[username] = reservations
                _atomic_json(pending_file, pending)
                return False

            reservations[source_ip] = current_time + RESERVATION_TTL
            pending[username] = reservations
            _atomic_json(pending_file, pending)
            return True
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.TimeoutExpired):
        # A known limit is security policy: do not silently bypass it when the
        # active-session scan or reservation store fails.
        return False


if __name__ == "__main__":
    user = os.environ.get("PAM_USER", "")
    host = os.environ.get("PAM_RHOST", "")
    if allowed(user, host):
        raise SystemExit(0)
    print("This SSH account has reached its allowed number of connected IP addresses.", file=sys.stderr)
    raise SystemExit(1)
