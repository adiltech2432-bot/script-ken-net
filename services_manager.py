#!/usr/bin/env python3
"""Manage local SSH and Xray accounts on Ubuntu without legacy helper scripts."""

from __future__ import annotations

import datetime as dt
import base64
import getpass
import ipaddress
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import socket
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

STATE = Path("/etc/kennet-panel/services.json")
EXPIRED_STATE = Path("/etc/kennet-panel/expired-accounts.json")
XRAY_CONFIG = Path("/usr/local/etc/xray/config.json")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
NAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
XRAY_PORTS = {"vless": 443, "vmess": 443, "trojan": 443, "shadowsocks": 443}
XRAY_LAYOUT = {
    "vless": ((10001, "ws", "/vless"), (10005, "grpc", "vless-grpc")),
    "vmess": ((10002, "ws", "/vmess"), (10006, "grpc", "vmess-grpc")),
    "trojan": ((10003, "ws", "/whatever/trojan-ws"), (10007, "grpc", "trojan-grpc")),
    "shadowsocks": ((10004, "ws", "/ss-ws"), (10008, "grpc", "ss-grpc")),
}
XRAY_WS_PROFILE = {
    "vless": {"path": "/vless", "sni": "Google.com"},
    "vmess": {"path": "/vmess", "sni": "Google.com"},
    "trojan": {"path": "/whatever/trojan-ws", "sni": "Google.com"},
    "shadowsocks": {"path": "/ss-ws", "sni": "domain"},
}
XRAY_ONLINE_CACHE_SECONDS = 2.5
XRAY_ONLINE_STALE_SECONDS = 15.0
_xray_online_ip_cache: tuple[float, dict[str, int]] | None = None
_xray_online_cache_lock = threading.Lock()
_xray_online_refresh_lock = threading.Lock()


def _normalize_xray_protocol(protocol: str) -> str:
    """Accept canonical IDs and the case/spacing used by menu labels."""
    key = str(protocol).strip().casefold()
    if key not in XRAY_PORTS:
        raise ValueError(f"Unsupported Xray protocol: {protocol!r}")
    return key


def _invalidate_xray_online_cache() -> None:
    global _xray_online_ip_cache
    with _xray_online_cache_lock:
        _xray_online_ip_cache = None


def _run(args: list[str], input_text: str | None = None) -> str:
    p = subprocess.run(args, input=input_text, text=True, capture_output=True, check=False)
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout or "Command failed").strip())
    return p.stdout.strip()


def _atomic(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise


def state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {"domain": "", "accounts": {}}


def expiry_timestamp(days: int = 0, *, trial_minutes: int | None = None) -> str:
    if trial_minutes is not None:
        if not 1 <= int(trial_minutes) <= 1440:
            raise ValueError("Trial duration must be between 1 and 1440 minutes")
        return (dt.datetime.now().replace(microsecond=0) + dt.timedelta(minutes=int(trial_minutes))).isoformat(timespec="seconds")
    return (dt.date.today() + dt.timedelta(days=int(days))).isoformat()


def expiry_reached(value: str, now: dt.datetime | None = None) -> bool:
    try:
        # Date-only account expiries end at 00:00 on the displayed date.
        # Trial expiries include a time and are enforced at that exact time.
        if isinstance(value, str) and len(value) == 10:
            expiry = dt.datetime.combine(dt.date.fromisoformat(value), dt.time.min)
        else:
            expiry = dt.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return False
    current = now or dt.datetime.now(expiry.tzinfo)
    if expiry.tzinfo is None and current.tzinfo is not None:
        current = current.replace(tzinfo=None)
    elif expiry.tzinfo is not None and current.tzinfo is None:
        current = current.replace(tzinfo=expiry.tzinfo)
    return expiry <= current


def prompt_trial_minutes() -> int:
    while True:
        try:
            minutes = int(input("Trial duration in minutes [1-1440]: ").strip())
        except ValueError:
            print("Enter a whole number from 1 to 1440.")
            continue
        if 1 <= minutes <= 1440:
            return minutes
        print("Trial duration must be between 1 and 1440 minutes.")


def _archive_expired(protocol: str, username: str, record: dict) -> None:
    """Keep non-secret expiry metadata so lists can continue to show EXPIRED."""
    try:
        archived = json.loads(EXPIRED_STATE.read_text(encoding="utf-8")) if EXPIRED_STATE.exists() else {}
    except (OSError, ValueError):
        archived = {}
    key = f"{protocol}:{username}"
    archived[key] = {"protocol": protocol, "username": username,
                     "expires_at": record.get("expires_at", "unknown"),
                     "expired_at": dt.date.today().isoformat(),
                     "trial": bool(record.get("trial")),
                     "max_ips": int(record.get("max_ips", 0) or 0)}
    _atomic(EXPIRED_STATE, json.dumps(archived, indent=2) + "\n")


def expired_accounts(protocol: str) -> list[dict]:
    try:
        archived = json.loads(EXPIRED_STATE.read_text(encoding="utf-8")) if EXPIRED_STATE.exists() else {}
    except (OSError, ValueError):
        return []
    return sorted((record for record in archived.values()
                   if record.get("protocol") == protocol), key=lambda item: item.get("username", "").casefold())


def selectable_account_names(protocol: str) -> list[str]:
    """Include live records and archived expired identities in account actions."""
    live = ssh_list() if protocol == "ssh" else xray_list(protocol)
    expired = [str(record.get("username", "")) for record in expired_accounts(protocol)]
    return sorted({name for name in [*live, *expired] if name}, key=str.casefold)


def forget_expired_account(protocol: str, username: str) -> None:
    """Remove an already-revoked account's history entry after explicit deletion."""
    try:
        archived = json.loads(EXPIRED_STATE.read_text(encoding="utf-8")) if EXPIRED_STATE.exists() else {}
    except (OSError, ValueError) as exc:
        raise RuntimeError("Could not read the expired-account archive") from exc
    key = f"{protocol}:{username}"
    if key not in archived:
        raise ValueError("Expired account archive record not found")
    del archived[key]
    _atomic(EXPIRED_STATE, json.dumps(archived, indent=2) + "\n")


def restore_expired_account(protocol: str, username: str, days: int) -> str | None:
    """Recreate an expired account under the same name, then clear its archive entry."""
    archived = next((item for item in expired_accounts(protocol)
                     if item.get("username") == username), None)
    if not archived:
        raise ValueError("Expired account archive record not found")
    if protocol == "ssh":
        password = _prompt_ssh_password()
        try:
            max_ips = int(input("Maximum simultaneous connected IPs [1, 0=unlimited]: ").strip() or "1")
        except ValueError as exc:
            raise ValueError("Allowed IP count must be a number") from exc
        credential = ssh_add(username, days, password=password, max_ips=max_ips)
    else:
        credential = xray_add(protocol, username, days)
    forget_expired_account(protocol, username)
    show_created_account(protocol, username, credential, days)
    return credential


def account_roster_rows(protocol: str, names: list[str], *, connections: dict[str, int] | None = None,
                        connection_unknown: str = "", connection_unit: str = "SESSIONS",
                        include_expired: bool = False) -> list[dict[str, object]]:
    """Build rows for active accounts; expired archive entries are opt-in."""
    import terminal_ui
    data = state().get("accounts", {})
    protocol = str(protocol).strip().casefold()
    active_names = {
        name for name in names
        if isinstance(data.get(name), dict)
        and str(data[name].get("protocol", "")).strip().casefold() == protocol
    }
    rows: list[dict[str, object]] = []
    for username in sorted(active_names, key=str.casefold):
        record = data.get(username, {})
        count = (connections or {}).get(username)
        if connections is None:
            connection = "UNKNOWN"
        else:
            count = int(count or 0)
            unit = connection_unit.upper()
            if unit in {"IP", "IPS"}:
                label = "IP" if count == 1 else "IPs"
            elif unit in {"SESSION", "SESSIONS"}:
                label = "session" if count == 1 else "sessions"
            else:
                label = unit if count == 1 else f"{unit}s"
            connection = f"{count} {label}"
        details = "TRIAL account" if record.get("trial") else "Regular account"
        if record.get("max_ips"):
            details += f" · IP limit {record['max_ips']}"
        if connection_unknown:
            details = connection_unknown
        rows.append({"name": username, "connection": connection,
                     "status": terminal_ui.expiry_status(record.get("expires_at")),
                     "expires": record.get("expires_at", "unknown"), "details": details})
    if include_expired:
        for record in expired_accounts(protocol):
            username = str(record.get("username", ""))
            if username in active_names:
                continue
            rows.append({"name": username, "connection": "OFFLINE", "status": "EXPIRED",
                         "expires": record.get("expires_at", "unknown"),
                         "details": "Access revoked automatically"})
    return sorted(rows, key=lambda row: str(row["name"]).casefold())


def _expire_linux_user(username: str) -> None:
    """Lock a managed Unix login and terminate its existing sessions before removal."""
    if not NAME_RE.fullmatch(username):
        raise ValueError("Invalid managed Linux username in expiry state")
    exists = subprocess.run(["id", "-u", username], capture_output=True, check=False)
    if exists.returncode:
        return
    # Lock and expire first. If either command fails, keep the record so the
    # timer retries instead of silently reporting a live account as revoked.
    subprocess.run(["usermod", "--lock", username], capture_output=True, check=True)
    subprocess.run(["chage", "--expiredate", "0", username], capture_output=True, check=True)
    if shutil.which("loginctl"):
        subprocess.run(["loginctl", "terminate-user", username], capture_output=True, check=False)
    if shutil.which("pkill"):
        subprocess.run(["pkill", "-KILL", "-u", username], capture_output=True, check=False)
    subprocess.run(["userdel", "-r", username], capture_output=True, check=True)


def _linux_account_expiry(username: str) -> dt.date | None:
    """Read a finite shadow expiry for a managed Linux login without exposing its hash."""
    if not NAME_RE.fullmatch(username):
        return None
    result = subprocess.run(["getent", "shadow", username], capture_output=True,
                            text=True, check=False)
    if result.returncode or not result.stdout:
        return None
    fields = result.stdout.rstrip("\n").split(":")
    if len(fields) < 8 or fields[0] != username or not fields[7]:
        return None
    try:
        days = int(fields[7])
        return dt.date(1970, 1, 1) + dt.timedelta(days=days) if days > 0 else None
    except (ValueError, OverflowError):
        return None


def set_domain(domain: str, *, issue_certificate: bool = True) -> None:
    domain = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError("Enter a fully qualified domain name, e.g. vpn.example.com")
    data = state()
    data["domain"] = domain
    _atomic(STATE, json.dumps(data, indent=2) + "\n")
    print(f"Domain saved: {domain}. Checking DNS and requesting its TLS certificate.")
    if issue_certificate:
        import gateway_manager
        gateway_manager.install()
        acquire_tls_certificate(domain)
        gateway_manager.install()


def automatic_provisioning() -> bool:
    """Return whether the first-boot wizard authorized unattended service setup."""
    return os.environ.get("KENNET_AUTO_PROVISION") == "1"


def confirm_action(prompt: str) -> bool:
    """Keep normal menu confirmations, while honoring the explicit full-setup wizard."""
    return automatic_provisioning() or input(prompt).strip() == "YES"


def open_ports(ports: list[tuple[str, int]]) -> None:
    """Add narrow host-firewall allowances; cannot change a VPS provider firewall."""
    ufw = shutil.which("ufw")
    if not ufw or subprocess.run([ufw, "status"], capture_output=True, text=True).stdout.lower().find("status: active") < 0:
        print("Host UFW is not active; no host firewall rules were changed.")
        print("If your VPS provider has a network firewall, allow these ports there as well:")
        for proto, port in ports:
            print(f"  {proto.upper()}/{port}")
        return
    print("The following UFW allow rules will be added:")
    for proto, port in ports:
        print(f"  {proto.upper()}/{port}")
    if not confirm_action("Type YES to apply these host-firewall rules: "):
        return
    for proto, port in ports:
        _run([ufw, "allow", f"{port}/{proto}"])


def install_ssh() -> None:
    if not shutil.which("sshd"):
        _run(["apt-get", "update"])
        _run(["apt-get", "install", "-y", "openssh-server"])
    _run(["systemctl", "enable", "--now", "ssh"])
    probe = subprocess.run(["sshd", "-T"], capture_output=True, text=True, check=False)
    if probe.returncode == 0 and "passwordauthentication no" in probe.stdout.lower():
        print("SSH password authentication is currently disabled. Enabling it increases exposure to password guessing.")
        if confirm_action("Type YES to enable password-based SSH logins for managed accounts: "):
            _atomic(Path("/etc/ssh/sshd_config.d/00-kennet-password-auth.conf"), "PasswordAuthentication yes\n", 0o644)
            _run(["sshd", "-t"])
            _run(["systemctl", "restart", "ssh"])
        else:
            print("SSH accounts can still use authorized keys; password login was not enabled.")
    open_ports([("tcp", 22)])


def install_ssh_ip_limit() -> None:
    """Install a fail-open PAM hook that enforces distinct remote IP limits."""
    source = Path(__file__).resolve().with_name("ssh_ip_limit.py")
    if not source.is_file():
        raise FileNotFoundError(f"SSH IP-limit helper is missing: {source}")
    pam_modules = list(Path("/usr/lib").glob("*/security/pam_exec.so")) + list(Path("/lib").glob("*/security/pam_exec.so"))
    if not pam_modules:
        raise RuntimeError("pam_exec.so is unavailable; cannot safely enable SSH IP limits")
    target = Path("/usr/local/lib/kennet-panel/ssh_ip_limit.py")
    target.parent.mkdir(parents=True, exist_ok=True)
    _atomic(target, source.read_text(encoding="utf-8"), 0o755)

    pam_file = Path("/etc/pam.d/sshd")
    if not pam_file.is_file():
        raise FileNotFoundError("/etc/pam.d/sshd is missing")
    original_pam = pam_file.read_text(encoding="utf-8")
    marker = "# BEGIN KEN-NET SSH DISTINCT-IP LIMIT"
    end_marker = "# END KEN-NET SSH DISTINCT-IP LIMIT"
    managed = f"{marker}\naccount requisite pam_exec.so quiet {target}\n{end_marker}"
    if marker in original_pam and end_marker in original_pam:
        before, rest = original_pam.split(marker, 1)
        _old, after = rest.split(end_marker, 1)
        updated_pam = before.rstrip() + "\n" + managed + after
    else:
        include = re.search(r"(?m)^\s*@include\s+common-account\s*$", original_pam)
        if include:
            updated_pam = original_pam[:include.start()] + managed + "\n" + original_pam[include.start():]
        else:
            account_line = re.search(r"(?m)^\s*account\s+", original_pam)
            if account_line:
                updated_pam = original_pam[:account_line.start()] + managed + "\n" + original_pam[account_line.start():]
            else:
                updated_pam = original_pam.rstrip() + "\n" + managed + "\n"

    pam_exec = Path("/etc/ssh/sshd_config.d/00-kennet-ip-limit.conf")
    original_ssh = pam_exec.read_text(encoding="utf-8") if pam_exec.exists() else None
    try:
        _atomic(pam_file, updated_pam, 0o644)
        effective = subprocess.run(["sshd", "-T"], capture_output=True, text=True, check=False)
        if effective.returncode:
            raise RuntimeError(effective.stderr.strip() or "Could not inspect sshd configuration")
        if "usepam yes" not in effective.stdout.lower():
            _atomic(pam_exec, "UsePAM yes\n", 0o644)
            _run(["sshd", "-t"])
            verified = subprocess.run(["sshd", "-T"], capture_output=True, text=True, check=False)
            if verified.returncode or "usepam yes" not in verified.stdout.lower():
                raise RuntimeError("SSH IP limits require UsePAM yes, but the effective SSH configuration did not enable it")
            _run(["systemctl", "restart", "ssh"])
    except Exception:
        _atomic(pam_file, original_pam, 0o644)
        if original_ssh is None:
            pam_exec.unlink(missing_ok=True)
        else:
            _atomic(pam_exec, original_ssh, 0o644)
        raise


def ssh_add(username: str, days: int, *, trial: bool = False, trial_minutes: int | None = None,
            password: str | None = None, max_ips: int = 0) -> str:
    if not NAME_RE.fullmatch(username) or not 1 <= days <= 3650:
        raise ValueError("Use a 3-32 character username and expiry from 1 to 3650 days")
    if not 0 <= int(max_ips) <= 128:
        raise ValueError("Allowed IP count must be from 0 (unlimited) to 128")
    if password is not None and (len(password) < 4 or any(char in password for char in "\r\n:")):
        raise ValueError("Password must be at least 4 characters and contain no line breaks or ':'")
    if subprocess.run(["id", "-u", username], capture_output=True).returncode == 0:
        raise ValueError("Username already exists")
    if max_ips:
        install_ssh_ip_limit()
    password = password or "".join(secrets.choice(string.ascii_letters + string.digits + "!@#%") for _ in range(20))
    expiry = expiry_timestamp(days, trial_minutes=trial_minutes if trial else None)
    # Date-only expiry is 00:00 on the displayed date. Shadow expiry has the
    # same day-level behavior; exact-time trials use the following shadow day
    # and are enforced by the expiry timer at their timestamp.
    expiry_day = dt.date.fromisoformat(expiry[:10])
    linux_expiry = (expiry_day if len(expiry) == 10 else expiry_day + dt.timedelta(days=1)).isoformat()
    try:
        _run(["useradd", "--create-home", "--shell", "/bin/sh", "--expiredate", linux_expiry, username])
    except Exception:
        # useradd may add the passwd/group entries before home creation fails.
        # Remove that partial system account so the failed attempt is retryable.
        if subprocess.run(["id", "-u", username], capture_output=True).returncode == 0:
            subprocess.run(["userdel", "-r", username], capture_output=True, check=False)
        raise
    try:
        _run(["chpasswd"], f"{username}:{password}\n")
    except Exception:
        subprocess.run(["userdel", "-r", username], capture_output=True)
        raise
    data = state()
    data["accounts"][username] = {"protocol": "ssh", "expires_at": expiry,
                                  "trial": trial, "max_ips": int(max_ips),
                                  # STATE is atomically written root-only (0600).
                                  # Keep the credential so account details can
                                  # render the user's requested copyable links.
                                  "password": password}
    _atomic(STATE, json.dumps(data, indent=2) + "\n")
    install_expiry_timer()
    return password


def udp_add(username: str, days: int = 30, *, trial: bool = False) -> str:
    """Create a password-backed account for ePro UDP-Custom's system auth."""
    if not NAME_RE.fullmatch(username) or not 1 <= int(days) <= 3650:
        raise ValueError("Use a 3-32 character username and validity from 1 to 3650 days")
    if subprocess.run(["id", "-u", username], capture_output=True, check=False).returncode == 0:
        raise ValueError("Username already exists")
    password = "".join(secrets.choice(string.ascii_letters + string.digits + "!@#%") for _ in range(20))
    expiry = (dt.date.today() + dt.timedelta(days=int(days))).isoformat()
    linux_expiry = expiry
    _run(["useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", "--expiredate", linux_expiry, username])
    try:
        _run(["chpasswd"], f"{username}:{password}\n")
    except Exception:
        subprocess.run(["userdel", username], capture_output=True, check=False)
        raise
    data = state()
    data["accounts"][username] = {"protocol": "udp", "expires_at": expiry, "trial": trial}
    _atomic(STATE, json.dumps(data, indent=2) + "\n")
    install_expiry_timer()
    return password


def udp_list() -> list[str]:
    return sorted(name for name, record in state().get("accounts", {}).items()
                  if record.get("protocol") == "udp")


def udp_remove(username: str) -> None:
    if username not in udp_list():
        raise ValueError("Managed UDP-Custom account not found")
    _run(["userdel", username])
    data = state(); data["accounts"].pop(username, None)
    _atomic(STATE, json.dumps(data, indent=2) + "\n")


def udp_renew(username: str, days: int) -> None:
    if username not in udp_list() or not 1 <= int(days) <= 3650:
        raise ValueError("Invalid UDP-Custom username or validity period")
    expiry = (dt.date.today() + dt.timedelta(days=int(days))).isoformat()
    # Shadow and panel expiry both take effect at 00:00 on the displayed date.
    os_expiry = expiry
    _run(["chage", "-E", os_expiry, username])
    data = state(); data["accounts"][username]["expires_at"] = expiry
    data["accounts"][username]["trial"] = False
    _atomic(STATE, json.dumps(data, indent=2) + "\n")


def ssh_list() -> list[str]:
    d = state()
    return sorted(u for u, a in d["accounts"].items() if a.get("protocol") == "ssh")


def ssh_remove(username: str) -> None:
    if username not in ssh_list():
        raise ValueError("Managed SSH account not found")
    _run(["userdel", "-r", username])
    d = state(); del d["accounts"][username]
    _atomic(STATE, json.dumps(d, indent=2) + "\n")


def ssh_renew(username: str, days: int) -> None:
    if username not in ssh_list(): raise ValueError("Managed SSH account not found")
    if not 1 <= days <= 3650: raise ValueError("Validity must be from 1 to 3650 days")
    expiry=(dt.date.today()+dt.timedelta(days=days)).isoformat()
    os_expiry=expiry
    _run(["chage","-E",os_expiry,username])
    data=state(); data["accounts"][username]["expires_at"]=expiry; data["accounts"][username]["trial"]=False
    _atomic(STATE,json.dumps(data,indent=2)+"\n")


def ssh_reset_password(username: str) -> str:
    """Set and retain a new SSH password in the root-only panel state."""
    if username not in ssh_list():
        raise ValueError("Managed SSH account not found")
    record = account_details("ssh", username)
    if expiry_reached(str(record.get("expires_at", ""))):
        raise ValueError("Cannot reset the password of an expired SSH account")
    password = "".join(secrets.choice(string.ascii_letters + string.digits + "!@#%") for _ in range(24))
    data = state()
    account = data["accounts"][username]
    previous_password = account.get("password")
    account["password"] = password
    _atomic(STATE, json.dumps(data, indent=2) + "\n")
    try:
        _run(["chpasswd"], f"{username}:{password}\n")
    except Exception:
        if previous_password is None:
            account.pop("password", None)
        else:
            account["password"] = previous_password
        _atomic(STATE, json.dumps(data, indent=2) + "\n")
        raise
    return password


def show_ssh_password_credentials(username: str, password: str) -> None:
    """Display and offer clipboard copies of the new credential and usable endpoints."""
    import terminal_ui
    record = account_details("ssh", username)
    fields = _ssh_account_fields(username, record, password=password)
    terminal_ui.detail_card(
        "SSH PASSWORD UPDATED", fields,
        note="The password is saved in root-only panel state so this screen can show the connection lines later. Existing sessions stay connected.",
    )
    links = [(str(label)[5:], str(value)) for label, value in fields
             if str(label).startswith("Link ") and not any(
                 marker in str(value).lower() for marker in
                 ("not configured", "not installed", "not available", "shown after password reset", "not active"))]
    terminal_ui.copy_prompt([("SSH username", username), ("SSH password", password),
                             ("Username and password", f"{username}:{password}"), *links])


def _server_public_ip() -> str:
    if shutil.which("curl"):
        result = subprocess.run(["curl", "-4fsS", "--max-time", "3", "https://api.ipify.org"],
                                capture_output=True, text=True, check=False)
        if result.returncode == 0 and re.fullmatch(r"[0-9.]+", result.stdout.strip()):
            return result.stdout.strip()
    result = subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"],
                            capture_output=True, text=True, check=False)
    match = re.search(r"\binet\s+([0-9.]+)/", result.stdout)
    return match.group(1) if match else "Unknown"


def _ssh_account_fields(username: str, record: dict, password: str | None = None) -> list[tuple[str, object]]:
    """Return grouped SSH credentials, active transports, and related service data."""
    snapshot = state()
    password = password if password is not None else record.get("password")
    server_ip = _server_public_ip()
    domain = snapshot.get("domain") or server_ip
    expiry = record.get("expires_at", "unknown")
    try:
        parsed = dt.date.fromisoformat(expiry)
        expiry = parsed.strftime("%b %d, %Y")
    except (TypeError, ValueError):
        pass

    def service_active(unit: str) -> bool:
        try:
            return subprocess.run(["systemctl", "is-active", "--quiet", unit], check=False,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=2).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    ssh_service = service_active("ssh.service")
    try:
        sshd = subprocess.run(["sshd", "-T"], capture_output=True, text=True, check=False, timeout=2)
        ssh_ports = (", ".join(f"{port}/TCP" for port in re.findall(r"(?m)^port\s+(\d+)$", sshd.stdout)) or "22/TCP") if ssh_service else "Not active"
    except (OSError, subprocess.SubprocessError):
        ssh_ports = "22/TCP" if ssh_service else "Not active"
    dropbear = service_active("kennet-dropbear.service")
    try:
        import gateway_manager
        gateway_ready = gateway_manager.is_ready()[0]
        websocket_ready = gateway_manager.websocket_bridge_ready()[0]
    except (ImportError, OSError, ValueError):
        gateway_ready = websocket_ready = False
    try:
        import udp_custom_manager
        udp_ready = udp_custom_manager.ready()[0]
    except (ImportError, OSError, ValueError, RuntimeError):
        udp_ready = False
    dns_config: dict = {}
    dns_accounts: dict = {}
    try:
        import dnstt_manager
        dns_config = json.loads(dnstt_manager.CONFIG.read_text(encoding="utf-8"))
        dns_accounts = dnstt_manager.list_accounts()
    except (ImportError, OSError, ValueError, AttributeError, json.JSONDecodeError):
        dns_config, dns_accounts = {}, {}
    nameserver = str(dns_config.get("nameserver_host") or "Not configured")
    resolver = str(dns_config.get("doh_url") or "Not configured")
    ovpn_tcp = service_active("openvpn-server@server-tcp.service")
    ovpn_udp = service_active("openvpn-server@server-udp.service")
    try:
        import openvpn_manager
        ovpn_accounts = openvpn_manager._account_state().get("accounts", {})
    except (ImportError, OSError, ValueError, RuntimeError):
        ovpn_accounts = {}
    try:
        peers = ssh_session_sources().get(username, [])
        hosts = set()
        for peer in peers:
            host = peer[1:peer.rfind("]:")] if peer.startswith("[") and "]:" in peer else peer.rpartition(":")[0] or peer
            hosts.add(host)
        sessions, remote_ips = len(peers), ", ".join(sorted(hosts)) or "none"
    except (OSError, RuntimeError, subprocess.SubprocessError):
        sessions, remote_ips = "Unavailable", "Unavailable"

    fields: list[tuple[str, object]] = [
        ("section", "ACCOUNT CREDENTIALS"),
        ("Username", username),
        ("Password", password if password is not None else "Not stored in recoverable form; type RESET below to create and display a new password"),
        ("Account status", "EXPIRED" if expiry_reached(record.get("expires_at", "")) else "ACTIVE"),
        ("Valid until", expiry),
        ("Account type", "TRIAL" if record.get("trial") else "REGULAR"),
        ("Current SSH sessions", sessions),
        ("Connected remote IPs", remote_ips),
        ("Allowed source IPs", "Unlimited" if not int(record.get("max_ips", 0)) else record.get("max_ips")),
        ("section", "SSH SERVICES SHARING THIS LOGIN"),
        ("Server public IP", server_ip),
        ("SSH host", domain),
        ("OpenSSH", f"ACTIVE · {ssh_ports}" if ssh_service else "NOT ACTIVE"),
        ("Dropbear", "ACTIVE · 109, 143/TCP" if dropbear else "NOT ACTIVE"),
        ("Dropbear WebSocket", "ACTIVE · 109, 443/TCP" if dropbear and gateway_ready and websocket_ready else "NOT CONFIGURED"),
        ("SSH WebSocket / HTTP Custom", "ACTIVE · 80, 8080/TCP" if gateway_ready and websocket_ready else "NOT CONFIGURED"),
        ("SSH TLS/WebSocket", "ACTIVE · 443/TCP" if gateway_ready and websocket_ready else "NOT CONFIGURED"),
        ("UDP Custom", "ACTIVE · UDP ports 1-65535 (reserved ports excluded)" if udp_ready else "NOT INSTALLED"),
        ("TLS certificate", "ACTIVE · TCP/443" if gateway_ready else "NOT CONFIGURED"),
        ("section", "SEPARATE SERVICES — DIFFERENT CREDENTIALS"),
        ("OpenVPN TCP", f"ACTIVE · 443, 1194/TCP · {len(ovpn_accounts)} separate certificate accounts" if ovpn_tcp else "NOT ACTIVE"),
        ("OpenVPN UDP", "ACTIVE · 2200/UDP (separate certificate account)" if ovpn_udp else "NOT ACTIVE"),
        ("OpenVPN WebSocket/TLS", "ACTIVE · TCP/443" if ovpn_tcp and gateway_ready and websocket_ready else "NOT CONFIGURED"),
        ("OpenVPN account with same username", "YES (separate certificate)" if username in ovpn_accounts else "NO"),
        ("DNS tunnel / SlowDNS", "Separate DNSTT service; it does not use the SSH password"),
        ("DNSTT router", "ACTIVE · 53/UDP" if service_active("kennet-dnstt-router.service") else "NOT ACTIVE"),
        ("DNSTT nameserver", nameserver),
        ("DNS-over-HTTPS resolver", resolver),
        ("Proxy Squid", "ACTIVE · 3128/TCP" if service_active("squid.service") else "NOT INSTALLED"),
        ("BadVPN UDP", ", ".join(f"{port}/UDP" for unit, port in (("badvpn1.service", 7100), ("badvpn2.service", 7200), ("badvpn3.service", 7300)) if service_active(unit)) or "NOT INSTALLED"),
    ]
    for endpoint_name, endpoint in sorted(dns_accounts.items(), key=lambda item: item[0].casefold()):
        key_dir = Path(str(endpoint.get("key_dir") or Path(dnstt_manager.ACCOUNT_DIR) / endpoint_name))
        key_file = key_dir / "server.pub"
        profile = key_dir / "client" / "client.txt"
        try:
            public_key = key_file.read_text(encoding="utf-8").strip()
        except OSError:
            public_key = "Not available"
        try:
            client_command = next((line.strip() for line in profile.read_text(encoding="utf-8").splitlines()
                                   if line.startswith("dnstt-client ")), "Not available")
        except OSError:
            client_command = "Not available"
        endpoint_service = str(endpoint.get("service", ""))
        fields.extend([
            ("section", f"DNSTT ENDPOINT · {endpoint_name}"),
            ("Endpoint host", endpoint.get("domain", "unknown")),
            ("Endpoint service", "ACTIVE" if endpoint_service and service_active(endpoint_service) else "NOT ACTIVE"),
            ("DNS backend port", f"{endpoint.get('port', 'unknown')}/UDP"),
            ("Client local port", endpoint.get("local_port", "unknown")),
            ("Endpoint valid until", endpoint.get("expires_at", "unknown")),
            ("DNSTT public key", public_key),
            ("DNSTT client profile", profile),
            (f"Link DNSTT command · {endpoint_name}", client_command),
            (f"Link DNSTT public key · {endpoint_name}", public_key),
        ])
    fields.extend([
        ("section", "COPYABLE SSH CONNECTION DATA"),
        ("Link OpenSSH command", f"ssh {username}@{domain} -p {ssh_ports.split(',')[0].split('/')[0]}" if ssh_service else "OpenSSH is not active"),
        ("Link UDP Custom", f"{domain}:1-65535@{username}:{password}" if udp_ready and password else "Shown after password reset" if udp_ready else "UDP Custom is not installed"),
        ("Link SSH WebSocket", f"{domain}:80@{username}:{password}" if gateway_ready and websocket_ready and password else "Shown after password reset" if gateway_ready and websocket_ready else "Not configured"),
        ("Link SSH TLS endpoint", f"{domain}:443@{username}:{password}" if gateway_ready and websocket_ready and password else "Shown after password reset" if gateway_ready and websocket_ready else "Not configured"),
        ("Link WSS payload", f"GET /ssh-ws HTTP/1.1[crlf]Host: {domain}[crlf]Upgrade: websocket[crlf][crlf]" if gateway_ready and websocket_ready else "Not configured"),
    ])
    return fields


def _prompt_ssh_password() -> str:
    print("SSH password rules: at least 4 characters; ':' and line breaks are not allowed.")
    while True:
        first = getpass.getpass("Password (input hidden): ")
        if len(first) < 4 or any(char in first for char in "\r\n:"):
            print("Invalid password. Use at least 4 characters and avoid ':' or line breaks.")
            continue
        return first


def install_expiry_timer() -> None:
    service = """[Unit]
Description=Expire Kennet managed accounts
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/kennet-panel/services_manager.py --expire
"""
    timer = """[Unit]
Description=Periodic Kennet account expiry check
[Timer]
OnBootSec=5s
OnUnitInactiveSec=5s
OnCalendar=*-*-* 00:00:00
AccuracySec=1s
Persistent=true
[Install]
WantedBy=timers.target
"""
    _atomic(Path("/etc/systemd/system/kennet-account-expiry.service"), service, 0o644)
    _atomic(Path("/etc/systemd/system/kennet-account-expiry.timer"), timer, 0o644)
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "kennet-account-expiry.timer"])
    # Restart so an already-installed timer picks up the 5-second cadence.
    _run(["systemctl", "restart", "kennet-account-expiry.timer"])


def purge_expired(today: dt.date | None = None, *, strict: bool = False) -> list[str]:
    current = dt.datetime.now()
    today = today or current.date()
    expiry_now = dt.datetime.combine(today, current.time())
    data = state()
    expired = []
    cleanup_errors: list[str] = []
    xray_expired = []
    for username, record in list(data.get("accounts", {}).items()):
        value = record.get("expires_at")
        if not value or str(value).lower() in {"unknown", "none", "no expiry"}:
            # Older panel records can lack expiry metadata while Linux still
            # stores an expiry in shadow. Only use this fallback for a managed
            # SSH/UDP identity; accounts with no finite system expiry remain.
            os_expiry = _linux_account_expiry(username) if record.get("protocol") in {"ssh", "udp"} else None
            if os_expiry is None:
                continue
            value = (os_expiry - dt.timedelta(days=1)).isoformat()
            record["expires_at"] = value
            _atomic(STATE, json.dumps(data, indent=2) + "\n")
            is_expired = expiry_reached(value, now=expiry_now)
        else:
            try:
                is_expired = expiry_reached(value, now=expiry_now)
            except (TypeError, ValueError):
                continue
        if not is_expired:
            continue
        if record.get("protocol") in {"ssh", "udp"}:
            try:
                _expire_linux_user(username)
            except Exception as exc:
                if not strict:
                    raise
                cleanup_errors.append(f"{record.get('protocol', 'SSH').upper()} {username}: {exc}")
                continue
        elif record.get("protocol") in XRAY_PORTS:
            xray_expired.append((username, record["protocol"]))
        else:
            continue
        expired.append(username)
    if xray_expired:
        xray_names = {username for username, _protocol in xray_expired}
        try:
            cfg = get_xray_config()
            expired_by_protocol: dict[str, set[str]] = {}
            for username, protocol in xray_expired:
                expired_by_protocol.setdefault(protocol, set()).add(username)
            for item in cfg.get("inbounds", []):
                tag = item.get("tag", "")
                for protocol, usernames in expired_by_protocol.items():
                    if tag in _managed_tags(protocol):
                        item.setdefault("settings", {})["clients"] = [
                            client for client in item.get("settings", {}).get("clients", [])
                            if client.get("email") not in usernames]
            _write_xray(cfg)
        except Exception as exc:
            if not strict:
                raise
            cleanup_errors.append(f"Xray: {exc}")
            # Do not archive/remove Xray records if the active config could not
            # be updated; preserve them so a later cleanup can retry safely.
            expired = [username for username in expired if username not in xray_names]
    for username in expired:
        record = dict(data["accounts"].get(username, {}))
        _archive_expired(record.get("protocol", "unknown"), username, record)
        data["accounts"].pop(username, None)
    if expired:
        _atomic(STATE, json.dumps(data, indent=2) + "\n")
    try:
        import wireguard_manager
        peers = wireguard_manager.list_peers()
        removed = wireguard_manager.purge_expired(today)
        for name in removed:
            _archive_expired("wireguard", name, peers.get(name, {}))
        expired.extend("wireguard:" + name for name in removed)
    except Exception as exc:
        if strict:
            cleanup_errors.append(f"WireGuard: {exc}")
        elif not isinstance(exc, (ImportError, FileNotFoundError, RuntimeError, ValueError)):
            raise
    try:
        import dnstt_manager
        accounts = dnstt_manager.list_accounts()
        removed = dnstt_manager.purge_expired(today)
        for name in removed:
            _archive_expired("dnstt", name, accounts.get(name, {}))
        expired.extend("dnstt:" + name for name in removed)
    except Exception as exc:
        if strict:
            cleanup_errors.append(f"DNSTT: {exc}")
        elif not isinstance(exc, (ImportError, FileNotFoundError, RuntimeError, ValueError)):
            raise
    try:
        import openvpn_manager
        accounts = openvpn_manager._account_state().get("accounts", {})
        removed = openvpn_manager.purge_expired(today)
        for name in removed:
            _archive_expired("openvpn", name, accounts.get(name, {}))
        expired.extend("openvpn:" + name for name in removed)
    except Exception as exc:
        if strict:
            cleanup_errors.append(f"OpenVPN: {exc}")
        elif not isinstance(exc, (ImportError, FileNotFoundError, RuntimeError, ValueError)):
            raise
    if cleanup_errors:
        removed_summary = ", ".join(expired) if expired else "none"
        raise RuntimeError("Expired-account cleanup incomplete for " + "; ".join(cleanup_errors) +
                           f". Accounts removed successfully: {removed_summary}")
    return expired


def account_details(protocol: str, username: str) -> dict:
    record = state().get("accounts", {}).get(username)
    if not record or str(record.get("protocol", "")).strip().casefold() != str(protocol).strip().casefold():
        raise ValueError("Managed account not found")
    return {"username": username, **record}


def _ensure_xray_online_stats(cfg: dict) -> bool:
    """Enable Xray's local-only online-IP stats API without changing client transports."""
    changed = False
    if not isinstance(cfg.get("stats"), dict):
        cfg["stats"] = {}
        changed = True

    api = cfg.setdefault("api", {})
    if not isinstance(api, dict):
        api = {}
        cfg["api"] = api
        changed = True
    services = api.setdefault("services", [])
    if not isinstance(services, list):
        services = []
        api["services"] = services
        changed = True
    if "StatsService" not in services:
        services.append("StatsService")
        changed = True

    inbounds = cfg.setdefault("inbounds", [])
    if not isinstance(inbounds, list):
        inbounds = []
        cfg["inbounds"] = inbounds
        changed = True
    api_inbound = next((item for item in inbounds
                        if isinstance(item, dict) and item.get("tag") == "kennet-api"
                        and item.get("protocol") == "dokodemo-door"), None)
    if api_inbound is None:
        # Reuse a conventional loopback API listener where possible; otherwise
        # allocate a free local-only port. Never bind the management API publicly.
        api_inbound = next((item for item in inbounds
                            if isinstance(item, dict) and item.get("protocol") == "dokodemo-door"
                            and item.get("listen") in ("127.0.0.1", "::1")
                            and item.get("tag") == "api"), None)
        if api_inbound is None:
            used = {int(item.get("port", 0)) for item in inbounds if isinstance(item, dict)
                    and str(item.get("port", "")).isdigit()}
            port = None
            for candidate in range(10085, 10186):
                if candidate in used:
                    continue
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    probe.bind(("127.0.0.1", candidate))
                except OSError:
                    continue
                finally:
                    probe.close()
                port = candidate
                break
            if port is None:
                raise RuntimeError("No free loopback port is available for Xray online statistics API")
            api_inbound = {"tag": "kennet-api", "listen": "127.0.0.1", "port": port,
                           "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}
            inbounds.append(api_inbound)
            changed = True
    if api_inbound.get("listen") != "127.0.0.1":
        api_inbound["listen"] = "127.0.0.1"
        changed = True
    settings = api_inbound.setdefault("settings", {})
    if not isinstance(settings, dict):
        settings = {}
        api_inbound["settings"] = settings
        changed = True
    if settings.get("address") != "127.0.0.1":
        settings["address"] = "127.0.0.1"
        changed = True
    api_port = int(api_inbound["port"])
    api_tag = str(api_inbound.get("tag", "kennet-api"))

    # Xray creates the API outbound internally using api.tag. Routing the API
    # inbound to a regular freedom outbound sends the API request back through
    # the same inbound and creates a tight loop (and makes StatsService unusable).
    outbounds = cfg.setdefault("outbounds", [])
    if not isinstance(outbounds, list):
        outbounds = []
        cfg["outbounds"] = outbounds
        changed = True
    # Older panel builds wrote an explicit outbound with protocol "api".
    # Xray's API outbound is generated from cfg["api"]; the protocol is not valid.
    valid_outbounds = [item for item in outbounds
                       if not (isinstance(item, dict) and item.get("protocol") == "api")]
    if len(valid_outbounds) != len(outbounds):
        outbounds[:] = valid_outbounds
        changed = True

    api_service_tag = str(api.get("tag") or api_tag).strip() or api_tag
    outbound_tags = {str(item.get("tag")) for item in outbounds
                     if isinstance(item, dict) and item.get("tag")}
    if api_service_tag in outbound_tags:
        base_tag = "kennet-api-service"
        api_service_tag = base_tag
        suffix = 1
        while api_service_tag in outbound_tags:
            suffix += 1
            api_service_tag = f"{base_tag}-{suffix}"
    if api.get("tag") != api_service_tag:
        api["tag"] = api_service_tag
        changed = True

    routing = cfg.setdefault("routing", {})
    if not isinstance(routing, dict):
        routing = {}
        cfg["routing"] = routing
        changed = True
    rules = routing.setdefault("rules", [])
    if not isinstance(rules, list):
        rules = []
        routing["rules"] = rules
        changed = True

    # Replace stale API-inbound routes instead of leaving a higher-priority
    # freedom route in front of the correct internal API outbound.
    other_rules = []
    for rule in rules:
        inbound_tags = rule.get("inboundTag") if isinstance(rule, dict) else None
        if not isinstance(inbound_tags, list) or api_tag not in inbound_tags:
            other_rules.append(rule)
            continue
        remaining_tags = [tag for tag in inbound_tags if tag != api_tag]
        if remaining_tags:
            preserved_rule = dict(rule)
            preserved_rule["inboundTag"] = remaining_tags
            other_rules.append(preserved_rule)
    api_rule = {"type": "field", "inboundTag": [api_tag], "outboundTag": api_service_tag}
    new_rules = [api_rule, *other_rules]
    if new_rules != rules:
        rules[:] = new_rules
        changed = True

    policy = cfg.setdefault("policy", {})
    if not isinstance(policy, dict):
        policy = {}
        cfg["policy"] = policy
        changed = True
    levels = policy.setdefault("levels", {})
    if not isinstance(levels, dict):
        levels = {}
        policy["levels"] = levels
        changed = True
    client_levels = {str(client.get("level", 0))
                     for inbound in inbounds if isinstance(inbound, dict)
                     for client in (((inbound.get("settings") or {}).get("clients") or [])
                                    if isinstance(inbound.get("settings") or {}, dict) else [])
                     if isinstance(client, dict)}
    client_levels.add("0")
    for level in client_levels:
        level_policy = levels.setdefault(level, {})
        if not isinstance(level_policy, dict):
            level_policy = {}
            levels[level] = level_policy
            changed = True
        if level_policy.get("statsUserOnline") is not True:
            level_policy["statsUserOnline"] = True
            changed = True

    return changed


def _xray_api_port(cfg: dict) -> int:
    inbound = next((item for item in cfg.get("inbounds", [])
                    if item.get("tag") == "kennet-api"), None)
    if inbound is None:
        inbound = next((item for item in cfg.get("inbounds", [])
                        if item.get("protocol") == "dokodemo-door"
                        and item.get("listen") == "127.0.0.1" and item.get("tag") == "api"), None)
    return int(inbound["port"]) if inbound else 0


def xray_online_ip_counts(protocol: str) -> dict[str, int]:
    """Return Xray's active unique client IP count by account email.

    Xray's ``-all`` API endpoint lets the dashboard read every account in one
    bounded request. A very short shared cache prevents four Xray protocol
    cards from issuing the same query during one screen refresh.
    """
    global _xray_online_ip_cache
    protocol = _normalize_xray_protocol(protocol)
    usernames = xray_list(protocol)
    if not usernames:
        return {}
    now = time.monotonic()
    with _xray_online_cache_lock:
        cache = _xray_online_ip_cache
    if cache is not None and now - cache[0] < XRAY_ONLINE_CACHE_SECONDS:
        cached = cache[1]
        return {username: cached.get(username, 0) for username in usernames}

    cfg = get_xray_config()
    port = _xray_api_port(cfg)
    if not port:
        raise RuntimeError("Xray online-statistics API is not configured; reinstall/configure Xray first")
    result = subprocess.run(
        ["xray", "api", "statsonlineiplist", f"--server=127.0.0.1:{port}", "-timeout=1", "-all"],
        capture_output=True, text=True, check=False, timeout=2,
    )
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Xray online statistics query failed").strip())
    try:
        payload = json.loads((result.stdout or "{}").strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError("Xray online statistics returned unreadable data") from exc
    online_users = payload.get("users") if isinstance(payload, dict) else None
    # Xray's API serializes an empty users list as `{}`. That is a valid
    # no-connections result; treat it as zero for every managed account.
    if online_users is None and payload == {}:
        online_users = []
    if not isinstance(online_users, list):
        raise RuntimeError("Xray all-users response did not contain a users list")

    counts: dict[str, int] = {}
    for entry in online_users:
        if not isinstance(entry, dict) or not isinstance(entry.get("email"), str):
            continue
        ips = entry.get("ips")
        if isinstance(ips, list):
            addresses = {item.get("ip") for item in ips
                         if isinstance(item, dict) and isinstance(item.get("ip"), str) and item["ip"]}
        elif isinstance(ips, dict):
            addresses = {str(address) for address in ips if address}
        else:
            raise RuntimeError("Xray online-IP response did not contain an IP list")
        counts[entry["email"]] = len(addresses)

    with _xray_online_cache_lock:
        _xray_online_ip_cache = (now, counts)
    return {username: counts.get(username, 0) for username in usernames}


def cached_xray_online_ip_counts(protocol: str) -> dict[str, int] | None:
    """Return a recent Xray snapshot without blocking the terminal UI."""
    protocol = _normalize_xray_protocol(protocol)
    usernames = xray_list(protocol)
    if not usernames:
        return {}
    with _xray_online_cache_lock:
        cache = _xray_online_ip_cache
    if cache is None or time.monotonic() - cache[0] > XRAY_ONLINE_STALE_SECONDS:
        return None
    return {username: cache[1].get(username, 0) for username in usernames}


def refresh_xray_online_ip_counts_async() -> None:
    """Refresh the shared Xray online snapshot on a daemon thread for the TUI."""
    now = time.monotonic()
    with _xray_online_cache_lock:
        cache = _xray_online_ip_cache
    if cache is not None and now - cache[0] < XRAY_ONLINE_CACHE_SECONDS:
        return
    if not _xray_online_refresh_lock.acquire(blocking=False):
        return

    def refresh() -> None:
        global _xray_online_ip_cache
        try:
            for protocol in XRAY_PORTS:
                if xray_list(protocol):
                    xray_online_ip_counts(protocol)
                    return
            with _xray_online_cache_lock:
                _xray_online_ip_cache = (time.monotonic(), {})
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, json.JSONDecodeError):
            # Leave the last successful sample in place; the UI marks it
            # unknown after XRAY_ONLINE_STALE_SECONDS rather than freezing.
            pass
        finally:
            _xray_online_refresh_lock.release()

    threading.Thread(target=refresh, name="kennet-xray-online-stats", daemon=True).start()


def active_connections(protocol: str) -> dict[str, int]:
    if protocol in {"ssh", "udp"}:
        return ssh_session_counts() if protocol == "ssh" else {}
    if protocol in XRAY_PORTS:
        return xray_online_ip_counts(protocol)
    raise ValueError(f"Connection counting is not implemented for {protocol}")


def ssh_session_ips() -> dict[str, list[str]]:
    sessions = ssh_session_sources()
    result: dict[str, list[str]] = {}
    for username, peers in sessions.items():
        hosts = set()
        for peer in peers:
            if peer.startswith("[") and "]:" in peer:
                hosts.add(peer[1:peer.rfind("]:")])
            else:
                hosts.add(peer.rpartition(":")[0] or peer)
        result[username] = sorted(hosts)
    return result


def ssh_session_sources() -> dict[str, list[str]]:
    """Map established SSH TCP sessions to login users and remote endpoints."""
    sessions: dict[str, set[str]] = {}
    managed = set(ssh_list())
    if not managed:
        return {}
    sockets = subprocess.run(["ss", "-Htnp", "state", "established"], capture_output=True,
                             text=True, check=False, timeout=2)
    processes = subprocess.run(["ps", "-eo", "user=,pid=,args="], capture_output=True,
                               text=True, check=False, timeout=2)
    if getattr(sockets, "returncode", 0):
        raise RuntimeError((sockets.stderr or "Could not inspect established SSH sessions").strip())
    if getattr(processes, "returncode", 0):
        raise RuntimeError((processes.stderr or "Could not map SSH sessions to account names").strip())
    pid_users: dict[str, str] = {}
    for line in processes.stdout.splitlines():
        fields = line.strip().split(None, 2)
        if len(fields) != 3 or not fields[1].isdigit():
            continue
        process_title = fields[2]
        # OpenSSH may title a login child as "sshd: user@notty/pts/N" or
        # "sshd: user [priv]/[net]". Do not infer the login from the OS owner:
        # the master sshd runs as root and would misattribute sessions.
        match = re.match(r"^sshd:\s+([A-Za-z0-9_.-]{1,32})(?:@|\s+\[(?:priv|net|pam)\])", process_title)
        if match and match.group(1) in managed:
            pid_users[fields[1]] = match.group(1)
    for line in sockets.stdout.splitlines():
        pids = re.findall(r"pid=(\d+)", line)
        user = next((pid_users.get(pid) for pid in pids if pid_users.get(pid) in managed), None)
        if not user:
            continue
        fields = line.split()
        if len(fields) < 5:
            continue
        peer = fields[4]
        if peer.startswith("[") and "]:" in peer:
            host = peer[1:peer.rfind("]:")]
        else:
            host = peer.rpartition(":")[0]
        # Keep the remote source port: two devices behind one NAT share an IP,
        # but have distinct TCP sessions and therefore distinct source ports.
        sessions.setdefault(user, set()).add(peer or host)
    return {username: sorted(hosts) for username, hosts in sessions.items()}


def ssh_session_counts() -> dict[str, int]:
    """Count established SSH sessions per account (not unique physical devices)."""
    return {username: len(sources) for username, sources in ssh_session_sources().items()}


def xray_renew(protocol: str, username: str, days: int) -> None:
    protocol = _normalize_xray_protocol(protocol)
    username = username.strip()
    if protocol not in XRAY_PORTS or not 1 <= int(days) <= 3650:
        raise ValueError("Invalid protocol or validity period")
    record = account_details(protocol, username)
    record["expires_at"] = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    record["trial"] = False
    if protocol in {"vless", "vmess", "trojan"} and record.get("credential") != username:
        # Apply the legacy account-name credential convention on renewal too.
        cfg = get_xray_config()
        for inbound in cfg.get("inbounds", []):
            if inbound.get("tag") in _managed_tags(protocol):
                for client in inbound.get("settings", {}).get("clients", []):
                    if client.get("email") == username:
                        if protocol in {"vless", "vmess"}:
                            client["id"] = username
                        else:
                            client["password"] = username
        _write_xray(cfg)
        record["credential"] = username
    data = state(); data["accounts"][username] = {k:v for k,v in record.items() if k != "username"}
    _atomic(STATE, json.dumps(data, indent=2) + "\n")


def _install_xray_core() -> None:
    if not shutil.which("xray"):
        _run(["apt-get", "update"])
        _run(["apt-get", "install", "-y", "curl", "ca-certificates"])
        script = subprocess.run(["curl", "-fsSL", "https://github.com/XTLS/Xray-install/raw/main/install-release.sh"], capture_output=True, text=True, check=True).stdout
        p = subprocess.run(["bash", "-s", "--", "install"], input=script, text=True, capture_output=True)
        if p.returncode:
            raise RuntimeError((p.stderr or p.stdout).strip())


def xray_install() -> None:
    if not confirm_action("This will install/configure the official Xray-core service. Type YES to continue: "):
        return
    _install_xray_core()
    if not XRAY_CONFIG.exists():
        _atomic(XRAY_CONFIG, json.dumps({"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[]}}, indent=2)+"\n", 0o644)
    original = XRAY_CONFIG.read_text(encoding="utf-8")
    config = json.loads(original)
    migrated = _migrate_legacy_xray_inbounds(config)
    transport_updated = _refresh_managed_transports(config)
    outbound_updated = _ensure_default_xray_outbound(config)
    stats_updated = _ensure_xray_online_stats(config)
    if migrated or transport_updated or outbound_updated or stats_updated:
        _atomic(XRAY_CONFIG, json.dumps(config, indent=2) + "\n", 0o644)
    check = subprocess.run(["xray", "run", "-test", "-config", str(XRAY_CONFIG)], capture_output=True, text=True)
    if check.returncode:
        if migrated or transport_updated or outbound_updated or stats_updated:
            _atomic(XRAY_CONFIG, original, 0o644)
        raise RuntimeError((check.stderr or check.stdout or "Xray configuration validation failed").strip())
    _run(["systemctl", "enable", "xray"])
    _run(["systemctl", "restart" if migrated or transport_updated or outbound_updated or stats_updated else "start", "xray"])
    active = subprocess.run(["systemctl", "is-active", "--quiet", "xray"], capture_output=True, check=False)
    if active.returncode:
        raise RuntimeError("Xray was installed, but xray.service did not become active; inspect: journalctl -u xray -n 80 --no-pager")
    if migrated:
        print("Migrated legacy TLS accounts to the shared WebSocket/gRPC inbounds: " + ", ".join(migrated))
    if transport_updated:
        print("Updated managed WebSocket/gRPC transport paths to match the current client profiles.")
    if outbound_updated:
        print("Repaired the missing Xray freedom outbound; client traffic now has a direct route.")
    if stats_updated:
        print("Enabled Xray per-account online IP statistics through a loopback-only API.")
    print("Xray Core is installed and running. Create an account in each protocol menu to add its WS/gRPC inbounds.")


def xray_reset_from_scratch() -> bool:
    """Replace the Xray config with a validated clean baseline and discard Xray test accounts."""
    if input("This removes all Xray inbounds, settings, managed accounts, and expired Xray records. Type RESET XRAY: ").strip() != "RESET XRAY":
        print("Xray reset cancelled.")
        return False
    _install_xray_core()

    old_config = XRAY_CONFIG.read_text(encoding="utf-8") if XRAY_CONFIG.is_file() else None
    old_state = STATE.read_text(encoding="utf-8") if STATE.is_file() else None
    old_expired = EXPIRED_STATE.read_text(encoding="utf-8") if EXPIRED_STATE.is_file() else None
    fresh = {
        "log": {"loglevel": "warning"},
        "inbounds": [],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        "routing": {"rules": []},
    }
    _ensure_xray_online_stats(fresh)

    def restore(path: Path, content: str | None, mode: int) -> None:
        if content is None:
            path.unlink(missing_ok=True)
        else:
            _atomic(path, content, mode)

    try:
        _atomic(XRAY_CONFIG, json.dumps(fresh, indent=2) + "\n", 0o644)
        check = subprocess.run(["xray", "run", "-test", "-config", str(XRAY_CONFIG)],
                               capture_output=True, text=True, check=False, timeout=15)
        if check.returncode:
            raise RuntimeError((check.stderr or check.stdout or "Fresh Xray config validation failed").strip())
        for action in ("enable", "restart"):
            result = subprocess.run(["systemctl", action, "xray"], capture_output=True,
                                    text=True, check=False, timeout=15)
            if result.returncode:
                raise RuntimeError((result.stderr or result.stdout or f"Could not {action} xray.service").strip())
        active = subprocess.run(["systemctl", "is-active", "--quiet", "xray"],
                                capture_output=True, text=True, check=False, timeout=5)
        if active.returncode:
            raise RuntimeError("Fresh Xray config validated, but xray.service did not become active")

        data = json.loads(old_state) if old_state else {"domain": "", "accounts": {}}
        accounts = data.get("accounts", {})
        if isinstance(accounts, dict):
            data["accounts"] = {name: record for name, record in accounts.items()
                                 if not isinstance(record, dict)
                                 or str(record.get("protocol", "")).strip().casefold() not in XRAY_PORTS}
        _atomic(STATE, json.dumps(data, indent=2) + "\n")
        if old_expired is not None:
            archived = json.loads(old_expired)
            if isinstance(archived, dict):
                archived = {key: record for key, record in archived.items()
                            if key.split(":", 1)[0].strip().casefold() not in XRAY_PORTS
                            and not (isinstance(record, dict)
                                     and str(record.get("protocol", "")).strip().casefold() in XRAY_PORTS)}
                _atomic(EXPIRED_STATE, json.dumps(archived, indent=2) + "\n")
    except Exception:
        restore(XRAY_CONFIG, old_config, 0o644)
        restore(STATE, old_state, 0o600)
        restore(EXPIRED_STATE, old_expired, 0o600)
        try:
            subprocess.run(["systemctl", "restart", "xray"], capture_output=True,
                           text=True, check=False, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
        raise

    _invalidate_xray_online_cache()
    print("Xray was rebuilt from a clean config. Xray test accounts and expired Xray records were removed; other services and the shared domain were preserved.")
    return True


def get_xray_config() -> dict:
    if not XRAY_CONFIG.exists():
        raise FileNotFoundError("Xray is not installed. Run Install Xray first.")
    return json.loads(XRAY_CONFIG.read_text())


def _ensure_default_xray_outbound(cfg: dict) -> bool:
    """Ensure an otherwise empty Xray config can forward accepted client traffic."""
    outbounds = cfg.get("outbounds")
    if not isinstance(outbounds, list):
        outbounds = []
        cfg["outbounds"] = outbounds
    if outbounds:
        return False
    outbounds.append({"protocol": "freedom", "tag": "direct"})
    return True


def ensure_xray_default_outbound() -> bool:
    """Repair an installed Xray config with no outbound and restart it safely."""
    if not XRAY_CONFIG.is_file():
        return False
    config = get_xray_config()
    if not _ensure_default_xray_outbound(config):
        return False
    _write_xray(config)
    return True


def configure_xray_online_stats() -> tuple[bool, bool, bool]:
    """Migrate Xray routing, transports, and per-user online-IP stats."""
    if not XRAY_CONFIG.is_file() or not shutil.which("xray"):
        return False, False, False
    config = get_xray_config()
    outbound_updated = _ensure_default_xray_outbound(config)
    stats_updated = _ensure_xray_online_stats(config)
    transport_updated = _refresh_managed_transports(config)
    if not outbound_updated and not stats_updated and not transport_updated:
        return False, False, False
    _write_xray(config)
    return outbound_updated, stats_updated, transport_updated


def _write_xray(cfg: dict) -> None:
    _ensure_default_xray_outbound(cfg)
    _ensure_xray_online_stats(cfg)
    original = XRAY_CONFIG.read_text(encoding="utf-8") if XRAY_CONFIG.exists() else None
    _atomic(XRAY_CONFIG, json.dumps(cfg, indent=2) + "\n", 0o644)
    check = subprocess.run(["xray", "run", "-test", "-config", str(XRAY_CONFIG)], capture_output=True, text=True)
    if check.returncode:
        if original is not None: _atomic(XRAY_CONFIG, original, 0o644)
        raise RuntimeError((check.stderr or check.stdout).strip())
    try:
        _run(["systemctl", "restart", "xray"])
    except Exception:
        if original is not None: _atomic(XRAY_CONFIG, original, 0o644)
        subprocess.run(["systemctl", "restart", "xray"], capture_output=True)
        raise


def xray_add(protocol: str, username: str, days: int = 30, *, trial: bool = False, trial_minutes: int | None = None) -> str:
    protocol = _normalize_xray_protocol(protocol)
    if not isinstance(username, str):
        raise ValueError("Username must contain 3-32 English letters, numbers, or underscores")
    username = username.strip()
    if not NAME_RE.fullmatch(username):
        raise ValueError("Username must contain 3-32 English letters, numbers, or underscores")
    if not 1 <= int(days) <= 3650:
        raise ValueError("Validity must be between 1 and 3650 days")
    if protocol in {"vless", "vmess"} and len(username.encode("utf-8")) >= 30:
        raise ValueError("VLESS/VMess account names used as client IDs must be shorter than 30 bytes")
    data = state(); domain = data.get("domain", "")
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError("Configure the TLS domain before creating Xray accounts")
    if username in data["accounts"]:
        raise ValueError("Username already exists")
    cfg = get_xray_config()
    port = XRAY_PORTS[protocol]
    if not Path(f"/etc/letsencrypt/live/{domain}/fullchain.pem").is_file() or not Path(f"/etc/letsencrypt/live/{domain}/privkey.pem").is_file():
        raise FileNotFoundError(f"TLS certificate for {domain} is missing; request it from the TLS menu first")
    import gateway_manager
    gateway_ready, gateway_detail = gateway_manager.is_ready()
    if not gateway_ready:
        raise RuntimeError("Shared HAProxy/Nginx gateway is not ready: " + gateway_detail + ". Use TLS/Domain > Request / renew certificate first")
    # Xray supports custom string IDs for VLESS/VMess and maps them to UUIDv5.
    # This matches the working legacy profiles, which use the account name.
    credential = (username if protocol in {"vless", "vmess", "trojan"}
                  else secrets.token_urlsafe(24))
    client = _xray_client(protocol, username, credential)
    cfg.setdefault("inbounds", [])
    for inbound in _managed_protocol_inbounds(protocol, [client]):
        existing = next((item for item in cfg["inbounds"] if item.get("tag") == inbound["tag"]), None)
        if existing is None:
            cfg["inbounds"].append(inbound)
        else:
            current_clients = (existing.setdefault("settings", {}).setdefault("clients", []))
            existing["settings"]["clients"] = _upsert_xray_client(current_clients, client)
    _write_xray(cfg)
    expires = expiry_timestamp(days, trial_minutes=trial_minutes if trial else None)
    data["accounts"][username] = {"protocol":protocol,"credential":credential,"port":port,"expires_at":expires,"trial":trial}
    _atomic(STATE,json.dumps(data,indent=2)+"\n")
    install_expiry_timer()
    _invalidate_xray_online_cache()
    return credential


def xray_list(protocol: str) -> list[str]:
    protocol = _normalize_xray_protocol(protocol)
    return sorted(u for u, a in state()["accounts"].items()
                  if isinstance(a, dict) and str(a.get("protocol", "")).strip().casefold() == protocol)


def xray_remove(protocol: str, username: str) -> None:
    protocol = _normalize_xray_protocol(protocol)
    username = username.strip()
    data=state(); account=data["accounts"].get(username)
    if not account or str(account.get("protocol", "")).strip().casefold() != protocol: raise ValueError("Account not found")
    cfg=get_xray_config()
    for inbound in cfg.get("inbounds", []):
        if inbound.get("tag") in _managed_tags(protocol):
            inbound.setdefault("settings", {})["clients"] = [
                item for item in inbound.get("settings", {}).get("clients", []) if item.get("email") != username]
    _write_xray(cfg); del data["accounts"][username]
    _atomic(STATE,json.dumps(data,indent=2)+"\n")
    _invalidate_xray_online_cache()


def _managed_tags(protocol: str) -> set[str]:
    return {f"kennet-{protocol}-{network}" for _, network, _ in XRAY_LAYOUT[protocol]}


def _migrate_legacy_xray_inbounds(config: dict) -> list[str]:
    """Move this manager's old per-user TLS inbounds behind the shared TLS gateway."""
    legacy_tag = re.compile(r"^kennet-(vless|vmess|trojan|shadowsocks)-([A-Za-z0-9_]{3,32})$")
    clients: dict[str, list[dict]] = {protocol: [] for protocol in XRAY_LAYOUT}
    kept = []
    migrated = []
    for inbound in config.get("inbounds", []):
        match = legacy_tag.fullmatch(str(inbound.get("tag", "")))
        if not match or inbound.get("protocol") != match.group(1):
            kept.append(inbound)
            continue
        protocol, username = match.groups()
        if inbound.get("tag") in _managed_tags(protocol):
            kept.append(inbound)
            continue
        entries = (inbound.get("settings") or {}).get("clients", [])
        if not isinstance(entries, list):
            kept.append(inbound)
            continue
        valid = [dict(item) for item in entries if isinstance(item, dict) and item.get("email")]
        if not valid:
            kept.append(inbound)
            continue
        clients[protocol].extend(valid)
        migrated.append(username)
    if not migrated:
        return []

    config["inbounds"] = kept
    for protocol, entries in clients.items():
        if not entries:
            continue
        generated = _managed_protocol_inbounds(protocol, entries)
        for inbound in generated:
            existing = next((item for item in config["inbounds"] if item.get("tag") == inbound["tag"]), None)
            if existing is None:
                config["inbounds"].append(inbound)
                continue
            current = existing.setdefault("settings", {}).setdefault("clients", [])
            known = {item.get("email") for item in current if isinstance(item, dict)}
            current.extend(item for item in inbound["settings"]["clients"] if item.get("email") not in known)
    return sorted(set(migrated))


def _xray_client(protocol: str, username: str, credential: str) -> dict:
    if protocol in {"vless", "vmess"}:
        client = {"id": credential, "email": username}
        if protocol == "vmess":
            client["alterId"] = 0
        return client
    if protocol == "trojan":
        return {"password": credential, "email": username}
    return {"method": "chacha20-ietf-poly1305", "password": credential, "email": username}


def _upsert_xray_client(clients: list[dict], client: dict) -> list[dict]:
    """Replace stale credentials for this email while preserving other users."""
    result = []
    inserted = False
    for existing in clients:
        if isinstance(existing, dict) and existing.get("email") == client.get("email"):
            if not inserted:
                result.append(dict(client))
                inserted = True
            continue
        result.append(existing)
    if not inserted:
        result.append(dict(client))
    return result


def _managed_protocol_inbounds(protocol: str, clients: list[dict]) -> list[dict]:
    inbounds = []
    for port, network, path_or_service in XRAY_LAYOUT[protocol]:
        settings = {"clients": [dict(c) for c in clients]}
        if protocol == "vless":
            settings["decryption"] = "none"
        if protocol == "shadowsocks":
            settings["network"] = "tcp"
        stream = {
            "network": network,
            "security": "none",
            # The local Nginx gateway overwrites this header with a verified
            # client address: Cloudflare's visitor IP for a trusted edge, or
            # HAProxy's PROXY protocol peer for direct connections.
            "sockopt": {"trustedXForwardedFor": ["X-Forwarded-For"]},
        }
        if network == "ws":
            stream["wsSettings"] = {"path": path_or_service}
        else:
            stream["grpcSettings"] = {"serviceName": path_or_service}
        inbounds.append({"tag": f"kennet-{protocol}-{network}", "listen": "127.0.0.1",
                         "port": port, "protocol": protocol, "settings": settings,
                         "streamSettings": stream})
    return inbounds


def _refresh_managed_transports(config: dict) -> bool:
    """Refresh transport settings on existing manager-owned Xray inbounds."""
    changed = False
    for protocol in XRAY_LAYOUT:
        for expected in _managed_protocol_inbounds(protocol, []):
            current = next((item for item in config.get("inbounds", [])
                            if item.get("tag") == expected["tag"]), None)
            if current is None:
                continue
            for key in ("listen", "port", "streamSettings"):
                if current.get(key) != expected[key]:
                    current[key] = expected[key]
                    changed = True
    return changed


def client_link(protocol: str, username: str, credential: str, domain: str) -> str:
    port = XRAY_PORTS[protocol]
    label = username.replace(" ", "_")
    profile = XRAY_WS_PROFILE[protocol]
    sni = domain if profile["sni"] == "domain" else profile["sni"]
    encoded_path = quote(profile["path"], safe="")
    if protocol == "vless":
        return f"vless://{quote(credential, safe='')}@{domain}:{port}?encryption=none&security=tls&sni={sni}&type=ws&host={domain}&path={encoded_path}&allowInsecure=1#{label}"
    if protocol == "trojan":
        return f"trojan://{quote(credential, safe='')}@{domain}:{port}?security=tls&sni={sni}&type=ws&host={domain}&path={encoded_path}&allowInsecure=1#{label}"
    if protocol == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(f"chacha20-ietf-poly1305:{credential}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{domain}:{port}/?plugin=v2ray-plugin%3Btls%3Bhost%3D{domain}%3Bpath%3D%2Fss-ws#{label}"
    raw = json.dumps({"v":"2","ps":label,"add":domain,"port":str(port),"id":credential,"aid":"0","scy":"auto","net":"ws","type":"none","host":domain,"path":profile["path"],"tls":"tls","sni":sni,"allowInsecure":True}, separators=(",", ":")).encode()
    return "vmess://" + base64.b64encode(raw).decode()


def grpc_client_link(protocol: str, username: str, credential: str, domain: str) -> str:
    """Build a shareable gRPC URI for the account's parallel Xray inbound."""
    label = username.replace(" ", "_")
    service = {"vless": "vless-grpc", "vmess": "vmess-grpc",
               "trojan": "trojan-grpc", "shadowsocks": "ss-grpc"}[protocol]
    if protocol == "vmess":
        raw = json.dumps({"v": "2", "ps": label, "add": domain, "port": "443",
                          "id": credential, "aid": "0", "scy": "auto", "net": "grpc",
                          "type": "gun", "host": domain, "path": service,
                          "tls": "tls", "sni": domain}, separators=(",", ":")).encode()
        return "vmess://" + base64.b64encode(raw).decode()
    if protocol == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(f"chacha20-ietf-poly1305:{credential}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{domain}:443/?plugin=v2ray-plugin%3Btls%3Bmode%3Dgrpc%3Bhost%3D{domain}%3Bpath%3D%2F{service}#{label}-gRPC"
    if protocol == "trojan":
        return f"trojan://{credential}@{domain}:443?security=tls&sni={domain}&type=grpc&serviceName={service}#{label}-gRPC"
    return f"vless://{credential}@{domain}:443?encryption=none&security=tls&sni={domain}&type=grpc&serviceName={service}#{label}-gRPC"


def xray_account_fields(protocol: str, username: str, record: dict, domain: str) -> list[tuple[str, object]]:
    """Protocol-aware shared detail layout used after creation and from Show details."""
    credential = str(record.get("credential", ""))
    ws_profile = XRAY_WS_PROFILE[protocol]
    ws_path = ws_profile["path"]
    ws_sni = domain if ws_profile["sni"] == "domain" else ws_profile["sni"]
    grpc_service = {"vless": "vless-grpc", "vmess": "vmess-grpc",
                    "trojan": "trojan-grpc", "shadowsocks": "ss-grpc"}[protocol]
    credential_label = "Password" if protocol in {"trojan", "shadowsocks"} else "Client ID"
    return [
        ("Remarks", username),
        ("Host server", domain),
        ("Server name (SNI)", ws_sni),
        ("Port TLS", "443/TCP"),
        ("Protocol", protocol.upper()),
        ("Transport", "WebSocket / gRPC"),
        ("Security", "TLS"),
        ("WS path", ws_path),
        ("Allow insecure TLS", "Yes (legacy profile compatibility)"),
        ("gRPC service", grpc_service),
        (credential_label, credential),
        ("Link WS", client_link(protocol, username, credential, domain)),
        ("Link gRPC", grpc_client_link(protocol, username, credential, domain)),
        ("Valid until", record.get("expires_at", "unknown")),
        ("Account type", "TRIAL" if record.get("trial") else "REGULAR"),
    ]


def show_account_details(protocol: str, username: str) -> None:
    import terminal_ui
    record = account_details("ssh" if protocol == "dropbear" else protocol, username)
    if protocol in {"ssh", "dropbear", "udp"}:
        if protocol == "ssh":
            password = record.get("password")
            password = password if isinstance(password, str) and password else None
            if password is None and __import__("sys").stdin.isatty():
                choice = input("This account predates password display and its password cannot be recovered. Type RESET to set a new password and show complete connection lines, or press Enter to keep it: ").strip()
                if choice == "RESET":
                    password = ssh_reset_password(username)
                    show_ssh_password_credentials(username, password)
                    return
            fields = _ssh_account_fields(username, record, password=password)
            terminal_ui.detail_card(
                "SSH ACCOUNT & SERVICE DETAILS", fields,
                note="SSH-compatible transports share this Linux account. OpenVPN certificates and DNSTT endpoints use separate credentials.",
            )
            if password:
                copyable = [(str(label)[5:], str(value)) for label, value in fields
                            if str(label).startswith("Link ") and not any(
                                marker in str(value).lower() for marker in
                                ("not configured", "not installed", "not available", "shown after password reset", "not active"))]
                terminal_ui.copy_prompt(copyable)
            return
        if protocol == "udp":
            port_text = "UDP destination ports 1-65535 (reserved VPN/DNS ports excluded)"
            title = "UDP CUSTOM ACCOUNT"
        else:
            port_text = "22/TCP (OpenSSH)" + (", 109/TCP and 143/TCP (Dropbear)" if protocol == "dropbear" else "")
            title = f"{protocol.upper()} ACCOUNT"
        terminal_ui.detail_card(title, [
            ("Remarks", username), ("Host server", state().get("domain") or "VPS public IP"),
            ("Access ports", port_text), ("Protocol", protocol.upper()),
            ("Valid until", record.get("expires_at", "unknown")),
            ("Account type", "TRIAL" if record.get("trial") else "REGULAR"),
        ], note="Passwords are not stored in recoverable form. Renew the account to set a new password.")
        return
    domain = state().get("domain", "")
    terminal_ui.detail_card(f"XRAY/{protocol.upper()} ACCOUNT",
                            xray_account_fields(protocol, username, record, domain))
    terminal_ui.copy_prompt([("WebSocket link", client_link(protocol, username, record["credential"], domain)),
                             ("gRPC link", grpc_client_link(protocol, username, record["credential"], domain))])


def show_created_account(protocol: str, username: str, credential: str, days: int, *, trial: bool = False) -> None:
    import terminal_ui
    current = state()
    expires = current.get("accounts", {}).get(username, {}).get("expires_at") or expiry_timestamp(days)
    domain = current.get("domain") or "Use the VPS public IP or configured domain"
    if protocol in {"ssh", "dropbear", "udp"}:
        if protocol == "ssh":
            ssh_host = current.get("domain") or _server_public_ip()
            terminal_ui.detail_card(
                "SSH ACCOUNT & SERVICE DETAILS", _ssh_account_fields(username,
                    {"expires_at": expires, "trial": trial,
                     "max_ips": state().get("accounts", {}).get(username, {}).get("max_ips", 0)},
                    password=credential),
                note="One Linux account is shared by active SSH-compatible transports (OpenSSH, Dropbear, SSH WebSocket/TLS, and UDP Custom). OpenVPN, DNSTT, and Xray require their own account systems.",
            )
            copy_items = [("OpenSSH command", f"ssh {username}@{ssh_host} -p 22")]
            try:
                import gateway_manager
                if gateway_manager.is_ready()[0] and gateway_manager.websocket_bridge_ready()[0]:
                    copy_items.append(("SSH WebSocket endpoint", f"{ssh_host}:80@{username}:{credential}"))
                    copy_items.append(("SSH TLS/SSL endpoint (TCP/443)", f"{ssh_host}:443@{username}:{credential}"))
            except (ImportError, OSError, ValueError):
                pass
            if subprocess.run(["systemctl", "is-active", "--quiet", "kennet-dropbear.service"], check=False).returncode == 0:
                copy_items.append(("Dropbear endpoint (TCP/109)", f"{ssh_host}:109@{username}:{credential}"))
                copy_items.append(("Dropbear endpoint (TCP/143)", f"{ssh_host}:143@{username}:{credential}"))
            try:
                import udp_custom_manager
                if udp_custom_manager.ready()[0]:
                    copy_items.append(("UDP Custom endpoint", f"{ssh_host}:1-65535@{username}:{credential}"))
            except (ImportError, OSError, ValueError, RuntimeError):
                pass
            terminal_ui.copy_prompt(copy_items)
            return
        dropbear_active = subprocess.run(["systemctl", "is-active", "--quiet", "kennet-dropbear.service"], capture_output=True, check=False).returncode == 0
        access = ("UDP Custom: UDP ports 1-65535, excluding UDP/53 and configured VPN ports" if protocol == "udp"
                  else "22/TCP (OpenSSH)" + (", 109/TCP and 143/TCP (Dropbear)" if dropbear_active else ""))
        fields = [("Username", username), ("Password", credential), ("Host", domain),
                  ("Access ports", access), ("Valid until", expires),
                  ("Account type", "TRIAL" if trial else "REGULAR")]
        terminal_ui.detail_card(f"{protocol.upper()} ACCOUNT", fields, note="Password is displayed once. Save it securely.")
        return
    record = {"credential": credential, "expires_at": expires, "trial": trial}
    terminal_ui.detail_card(f"XRAY/{protocol.upper()} ACCOUNT",
                            xray_account_fields(protocol, username, record, current.get("domain", "")),
                            note="VLESS/VMess authenticate with a UUID client ID; Trojan authenticates with the account-name password.")
    terminal_ui.copy_prompt([("WebSocket link", client_link(protocol, username, credential, current.get("domain", ""))),
                             ("gRPC link", grpc_client_link(protocol, username, credential, current.get("domain", "")))])


def configure_tls() -> None:
    data=state(); domain=data.get("domain", "")
    if not DOMAIN_RE.fullmatch(domain): raise ValueError("Set the domain first")
    import gateway_manager
    gateway_manager.install()
    acquire_tls_certificate(domain)
    gateway_manager.install()


def install_ubuntu_package(package: str) -> None:
    """Install an Ubuntu package normally, falling back to official archives without changing APT sources."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", package):
        raise ValueError("Invalid Ubuntu package name")
    if shutil.which(package):
        return
    try:
        _run(["apt-get", "update"])
        _run(["apt-get", "install", "-y", package])
        return
    except RuntimeError as exc:
        original_error = str(exc)

    os_release = Path("/etc/os-release")
    if not os_release.is_file():
        raise RuntimeError(f"Could not install {package} using configured APT sources: {original_error}")
    values = {}
    for line in os_release.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip().strip('"')
    codename = values.get("VERSION_CODENAME", "")
    if values.get("ID") != "ubuntu" or not re.fullmatch(r"[a-z]+", codename):
        raise RuntimeError(f"Could not install {package} using configured APT sources: {original_error}")

    architecture = _run(["dpkg", "--print-architecture"])
    archive = "https://ports.ubuntu.com/ubuntu-ports" if architecture in {"arm64", "armhf", "ppc64el", "riscv64", "s390x"} else "https://archive.ubuntu.com/ubuntu"
    source_text = (
        f"deb {archive} {codename} main universe\n"
        f"deb {archive} {codename}-updates main universe\n"
        f"deb https://security.ubuntu.com/ubuntu {codename}-security main universe\n"
    )
    fd, source_file = tempfile.mkstemp(prefix="kennet-ubuntu-", suffix=".list")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(source_text)
        apt_options = ["-o", f"Dir::Etc::sourcelist={source_file}", "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0"]
        print(f"Configured APT mirrors failed. Retrying {package} installation against official Ubuntu archives without editing the server's APT source files.")
        _run(["apt-get", *apt_options, "update"])
        _run(["apt-get", *apt_options, "install", "-y", package])
    except RuntimeError as fallback_error:
        raise RuntimeError(f"Configured APT sources failed ({original_error}); official Ubuntu archive fallback for {package} failed ({fallback_error})") from fallback_error
    finally:
        Path(source_file).unlink(missing_ok=True)


def install_certbot() -> None:
    install_ubuntu_package("certbot")


def acquire_tls_certificate(domain: str) -> None:
    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)})
    except OSError as exc:
        raise ValueError(f"DNS lookup failed for {domain}; add an A/AAAA record pointing to this VPS first") from exc
    if not addresses:
        raise ValueError(f"No A/AAAA DNS records found for {domain}")
    public_ip = ""
    if shutil.which("curl"):
        public_ip = subprocess.run(["curl", "-4fsS", "--max-time", "8", "https://api.ipify.org"], capture_output=True, text=True, check=False).stdout.strip()
    if public_ip and public_ip not in addresses:
        print(f"Warning: {domain} resolves to {', '.join(addresses)}, while this VPS reports {public_ip}. Certificate validation may fail unless a DNS proxy forwards HTTP/80 here.")
    gateway_ready = all(subprocess.run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0
                        for unit in ("haproxy.service", "nginx.service"))
    listener = subprocess.run(["ss", "-Hltn", "sport", "=", ":80"], capture_output=True, text=True, check=False)
    if listener.stdout.strip() and not gateway_ready:
        raise RuntimeError("TCP/80 is occupied by another service; free it or configure HTTP-01 webroot routing first")
    open_ports([("tcp",80)])
    install_certbot()
    if gateway_ready:
        webroot = Path("/var/www/letsencrypt") / ".well-known/acme-challenge"
        webroot.mkdir(parents=True, exist_ok=True)
        challenge = ["--webroot", "-w", "/var/www/letsencrypt"]
    else:
        challenge = ["--standalone"]
    _run(["certbot", "certonly", *challenge, "--non-interactive", "--agree-tos",
          "--register-unsafely-without-email", "--preferred-challenges", "http", "-d", domain])
    haproxy_cert = f"/etc/haproxy/certs/{domain}.pem"
    hook = ("#!/bin/sh\nset -eu\n"
            f"install -d -m 0750 /etc/haproxy/certs\n"
            f"cat /etc/letsencrypt/live/{domain}/fullchain.pem /etc/letsencrypt/live/{domain}/privkey.pem > {haproxy_cert}\n"
            f"chmod 0600 {haproxy_cert}\n"
            "haproxy -c -f /etc/haproxy/haproxy.cfg\n"
            "nginx -t\n"
            "systemctl reload haproxy.service\n"
            "systemctl reload nginx.service\n")
    _atomic(Path("/etc/letsencrypt/renewal-hooks/deploy/kennet-gateway-tls.sh"), hook, 0o755)
    print(f"TLS certificate installed for {domain}. DNS addresses: {', '.join(addresses)}. TCP/80 must remain reachable for renewal.")


def menu(protocol: str) -> None:
    if protocol in {"ssh", "vless", "vmess", "trojan", "shadowsocks"}:
        account_menu(protocol)
        return
    while True:
        import terminal_ui
        if protocol == "tls":
            terminal_ui.option_cards("TLS CERTIFICATE / DOMAIN", [("1", "Set domain + request certificate"),
                ("2", "Request / renew certificate"), ("0", "Return")])
            choice=input("Select: ").strip()
            try:
                if choice=="0": return
                if choice=="1": set_domain(input("Domain name: "))
                elif choice=="2": configure_tls()
                else: print("Invalid selection")
            except (OSError,ValueError,RuntimeError,json.JSONDecodeError,subprocess.CalledProcessError) as exc: print(f"Operation failed: {exc}")
            continue
        terminal_ui.heading(f"{protocol.upper()} ACCOUNT MANAGER")
        print("1. Install / configure service")
        print("2. Set shared domain")
        if protocol in {"vless","vmess","trojan","shadowsocks"}: print("3. Check TLS certificate"); print("4. Create account"); print("5. List accounts"); print("6. Delete account")
        elif protocol == "ssh": print("3. Create account"); print("4. List accounts"); print("5. Delete account"); print("6. Renew account")
        print("0. Return")
        choice=input("Select: ").strip()
        try:
            if choice=="0": return
            if choice=="1":
                if protocol=="ssh": install_ssh()
                elif protocol in {"vless","vmess","trojan","shadowsocks"}: xray_install()
                else: print("This service does not yet have an independent installer.")
            elif choice=="2": set_domain(input("Domain name: "))
            elif protocol in {"vless","vmess","trojan","shadowsocks"} and choice=="3":
                d=state(); domain=d.get("domain", "")
                cert=Path(f"/etc/letsencrypt/live/{domain}/fullchain.pem")
                if cert.is_file(): print(f"TLS certificate is present for {domain}")
                else: print("Select TLS certificates / domain from the main protocol list to obtain a certificate first")
            elif protocol in {"vless","vmess","trojan","shadowsocks"} and choice=="4":
                username=input("Username: ").strip(); credential=xray_add(protocol,username)
                print("Client connection:")
                print(client_link(protocol,username,credential,state().get("domain","")))
            elif protocol in {"vless","vmess","trojan","shadowsocks"} and choice=="5": print("Accounts:", ", ".join(xray_list(protocol)) or "none")
            elif protocol in {"vless","vmess","trojan","shadowsocks"} and choice=="6": xray_remove(protocol,input("Username: ").strip())
            elif protocol=="ssh" and choice=="3":
                username=input("Username: ").strip(); days=int(input("Validity in days: ")); pwd=ssh_add(username,days); print(f"Password (shown once): {pwd}")
            elif protocol=="ssh" and choice=="4": print("Accounts:", ", ".join(ssh_list()) or "none")
            elif protocol=="ssh" and choice=="5": ssh_remove(input("Username: ").strip())
            elif protocol=="ssh" and choice=="6":
                username=input("Username: ").strip(); days=int(input("Extend validity by days: ")); ssh_renew(username,days)
            else: print("Invalid selection")
        except (OSError,ValueError,RuntimeError,json.JSONDecodeError,subprocess.CalledProcessError) as exc: print(f"Operation failed: {exc}")


def account_menu(protocol: str) -> None:
    import terminal_ui
    titles = {"ssh": "SSH VIP", "vless": "VLESS", "vmess": "VMESS", "trojan": "TROJAN", "shadowsocks": "SHADOWSOCKS"}
    title = titles[protocol]
    while True:
        terminal_ui.option_cards(f"{title} ACCOUNT MANAGER", [("01", "Install / configure service"),
            ("02", "Create account"), ("03", "Renew account"), ("04", "Delete account"),
            ("05", "Show account details"), ("06", "Create trial account"),
            ("07", "List accounts"), ("08", "Show connected sessions"),
            ("09", "Set domain / TLS certificate"),
            *(([("10", "Change account password")] if protocol == "ssh" else [])),
            ("00", "Return")])
        choice = input("Select option [00-10]: " if protocol == "ssh" else "Select option [00-09]: ").strip()
        try:
            if choice in {"0", "00"}:
                return
            if choice == "1":
                if protocol == "ssh": install_ssh()
                else: xray_install()
            elif choice == "9":
                if protocol == "ssh":
                    print("A domain is optional for standard SSH. Use the TLS / Domain menu for TLS setup.")
                else:
                    current = state().get("domain", "")
                    value = input(f"Domain name [{current}]: ").strip() or current
                    set_domain(value)
            elif choice in {"2", "6"}:
                trial = choice == "6"
                username = ("trial" + secrets.token_hex(3)) if trial else input("Username: ").strip()
                trial_minutes = prompt_trial_minutes() if trial else None
                days = 1 if trial else int(input("Validity in days [30]: ").strip() or "30")
                if protocol == "ssh":
                    password = _prompt_ssh_password()
                    try:
                        max_ips = int(input("Maximum simultaneous connected IPs [1, 0=unlimited]: ").strip() or "1")
                    except ValueError as exc:
                        raise ValueError("Allowed IP count must be a number") from exc
                    password = ssh_add(username, days, trial=trial, trial_minutes=trial_minutes, password=password, max_ips=max_ips)
                    show_created_account(protocol, username, password, days, trial=trial)
                elif protocol == "shadowsocks":
                    credential = xray_add(protocol, username, days, trial=trial, trial_minutes=trial_minutes)
                    show_created_account(protocol, username, credential, days, trial=trial)
                else:
                    credential = xray_add(protocol, username, days, trial=trial, trial_minutes=trial_minutes)
                    show_created_account(protocol, username, credential, days, trial=trial)
            elif choice == "3":
                purge_expired()
                names = selectable_account_names(protocol)
                expired = {str(record.get("username", "")): str(record.get("expires_at", "—"))
                           for record in expired_accounts(protocol)}
                username = terminal_ui.select_account(title, names, expired=expired)
                if username is None: continue
                days = int(input("Extend validity by days [30]: ").strip() or "30")
                live_names = set(ssh_list() if protocol == "ssh" else xray_list(protocol))
                if username in live_names:
                    if protocol == "ssh": ssh_renew(username, days)
                    else: xray_renew(protocol, username, days)
                    print("Account renewed.")
                else:
                    restore_expired_account(protocol, username, days)
                    print("Expired account recreated with the same username.")
            elif choice == "4":
                purge_expired()
                names = selectable_account_names(protocol)
                expired = {str(record.get("username", "")): str(record.get("expires_at", "—"))
                           for record in expired_accounts(protocol)}
                username = terminal_ui.select_account(title, names, expired=expired)
                if username is None: continue
                live_names = set(ssh_list() if protocol == "ssh" else xray_list(protocol))
                action = (f"Delete {username} and revoke its access?" if username in live_names
                          else f"Delete the archived expired record for {username}?")
                if input(action + " Type YES: ").strip() == "YES":
                    if username in live_names:
                        if protocol == "ssh": ssh_remove(username)
                        else: xray_remove(protocol, username)
                    else:
                        forget_expired_account(protocol, username)
                    print("Account deleted.")
            elif choice == "5":
                names = ssh_list() if protocol == "ssh" else xray_list(protocol)
                username = terminal_ui.select_account(title, names)
                if username is None: continue
                show_account_details(protocol, username)
            elif protocol == "ssh" and choice == "10":
                username = terminal_ui.select_account(title, ssh_list())
                if username is None: continue
                if input(f"Change the SSH password for {username}? Type RESET: ").strip() != "RESET":
                    print("Password change cancelled.")
                    continue
                password = ssh_reset_password(username)
                show_ssh_password_credentials(username, password)
            elif choice == "7":
                purge_expired()
                names = ssh_list() if protocol == "ssh" else xray_list(protocol)
                connections = active_connections(protocol) if protocol in XRAY_PORTS or protocol == "ssh" else None
                rows = account_roster_rows(protocol, names, connections=connections,
                    connection_unit="IP" if protocol in XRAY_PORTS else "SESSIONS")
                import terminal_ui
                terminal_ui.account_roster(f"{title} ACCOUNTS", rows,
                    note=("Xray counts unique client IP addresses reported for each account; devices behind one NAT may share an IP."
                          if protocol in XRAY_PORTS else "SSH rows count live authenticated TCP sessions; one device may open multiple sessions."))
            elif choice == "8":
                purge_expired()
                names = ssh_list() if protocol == "ssh" else xray_list(protocol)
                import terminal_ui
                if protocol == "ssh":
                    connections = active_connections("ssh")
                    ip_sessions = ssh_session_ips()
                    rows = account_roster_rows(protocol, names, connections=connections)
                    for row in rows:
                        row["details"] = "Remote IPs: " + (", ".join(ip_sessions.get(str(row["name"]), [])) or "none")
                    terminal_ui.account_roster(f"{title} LIVE CONNECTIONS", rows,
                        note="The count is concurrent authenticated TCP sessions, not physical devices; one device may open multiple sessions.")
                else:
                    sessions = active_connections(protocol)
                    rows = account_roster_rows(protocol, names, connections=sessions,
                                               connection_unit="IP")
                    terminal_ui.account_roster(f"{title} LIVE CONNECTIONS", rows,
                        note=f"Xray reports {sum(sessions.values())} active client IPs across these accounts; devices behind one NAT may share an IP.")
            else:
                print("Invalid selection.")
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
            print(f"Operation failed: {exc}")


def _expire_cli() -> int:
    expired = purge_expired()
    print("Expired accounts removed: " + (", ".join(expired) if expired else "none"))
    return 0


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--expire"]:
        raise SystemExit(_expire_cli())

