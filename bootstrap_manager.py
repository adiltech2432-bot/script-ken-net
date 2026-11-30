#!/usr/bin/env python3
"""First-boot provisioning for a clean, supported KEN-NET VPS."""

from __future__ import annotations

import os
import platform
import ipaddress
import re
import subprocess
from urllib.request import urlopen
from pathlib import Path
from typing import Callable


def supported_host(os_release: Path = Path("/etc/os-release"), machine: str | None = None) -> tuple[bool, str]:
    """Return whether this release supports the complete advertised protocol set."""
    values: dict[str, str] = {}
    try:
        for line in os_release.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"')
    except OSError as exc:
        return False, f"Cannot identify the operating system: {exc}"
    arch = (machine or platform.machine()).lower()
    if values.get("ID") != "ubuntu" or values.get("VERSION_ID") != "24.04":
        return False, "The full installer currently supports Ubuntu 24.04 LTS only."
    if arch not in {"x86_64", "amd64"}:
        return False, "The complete protocol set requires x86_64/amd64 (UDP Custom has no supported binary for this architecture)."
    return True, "Ubuntu 24.04 LTS / x86_64"


def provision_all(*, ask: Callable[[str], str] = input) -> bool:
    """Install and enable managed services, reporting external prerequisites."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise RuntimeError("Run the first-boot setup as root")
    supported, detail = supported_host()
    if not supported:
        raise RuntimeError(detail)
    if not os.isatty(0):
        raise RuntimeError("First-boot setup needs terminal input; run it from an SSH terminal")

    print("\nKEN-NET first-boot setup")
    print(f"Supported host: {detail}")
    print("Before continuing, point a DNS A record to this VPS and allow inbound TCP/80.")
    print("Provider firewalls and DNS delegation are external and cannot be changed by this installer.")
    print("Full setup enables password SSH for managed accounts and UDP Custom's broad UDP listener.")
    default_domain = os.environ.get("KENNET_DEFAULT_DOMAIN", "").strip().lower().rstrip(".")
    domain = _prompt_primary_domain(ask, default_domain).strip().lower().rstrip(".") or default_domain
    import services_manager
    import host_readiness

    if not services_manager.DOMAIN_RE.fullmatch(domain.lower().rstrip(".")):
        raise ValueError("A valid primary domain is required for the all-protocol setup")

    print("\n=== Host startup readiness ===")
    for message in host_readiness.prepare_host_readiness():
        print(message)

    public_ip = _public_ipv4()
    if public_ip:
        print(f"DNS needed: A {domain} -> {public_ip} (DNS only).")
        print(f"DNSTT later needs: A ns1.{domain} -> {public_ip}; NS dnstt.{domain} -> ns1.{domain}.")
    else:
        print(f"DNSTT later needs: A ns1.{domain} -> this VPS; NS dnstt.{domain} -> ns1.{domain}.")

    results: list[tuple[str, str]] = []

    def step(name: str, action: Callable[[], object]) -> bool:
        print(f"\n=== {name} ===")
        try:
            action()
            if not _verify_step(name, domain):
                raise RuntimeError("setup returned without leaving the expected service active")
        except Exception as exc:
            results.append((name, f"FAILED: {exc}"))
            print(f"{name} failed: {exc}")
            return False
        results.append((name, "OK"))
        return True

    # The user explicitly invoked the complete first-boot wizard, so its safe
    # installation defaults are applied without repeating per-service prompts.
    previous_auto = os.environ.get("KENNET_AUTO_PROVISION")
    os.environ["KENNET_AUTO_PROVISION"] = "1"
    try:
        # Configure the requested domain and obtain SSL before installing services
        # that rely on the shared TLS/WebSocket gateway.
        domain_ready = step("Domain, TLS certificate, HAProxy / Nginx gateway",
                            lambda: _set_domain_after_dns_check(domain, public_ip, services_manager))

        # These core services can still be prepared if external DNS/TLS is not ready.
        step("OpenSSH and account expiry", lambda: (services_manager.install_ssh(),
                                                      services_manager.install_ssh_ip_limit(),
                                                      services_manager.install_expiry_timer()))
        print("Xray setup can take several minutes while downloading the official core; no input is required.", flush=True)
        step("Xray Core (VLESS / VMess / Trojan / Shadowsocks)", services_manager.xray_install)
        step("Dropbear", _install_dropbear)

        if domain_ready:
            step("OpenVPN", _install_openvpn)
        else:
            results.append(("OpenVPN", "BLOCKED: requires working domain TLS certificate and TCP/80"))

        step("UDP Custom", _install_udp_custom)
        step("WireGuard", _install_wireguard)
        step("DNSTT tools, DNS router and endpoint manager", lambda: _install_dnstt(domain))
    finally:
        if previous_auto is None:
            os.environ.pop("KENNET_AUTO_PROVISION", None)
        else:
            os.environ["KENNET_AUTO_PROVISION"] = previous_auto

    try:
        startup_ok, startup_detail = _verify_host_startup_units()
    except (OSError, subprocess.SubprocessError) as exc:
        startup_ok, startup_detail = False, str(exc)
    results.append(("Host startup readiness", "OK" if startup_ok else f"FAILED: {startup_detail}"))

    print("\n=== Provisioning summary ===")
    for name, status in results:
        print(f"{status}: {name}")
    print("\nBefore clients can connect, configure the VPS provider firewall for the ports shown by `menu`.")
    print(f"For DNSTT, publish A ns1.{domain} -> this VPS and NS dnstt.{domain} -> ns1.{domain}.")
    print("The installer does not create test accounts or expose passwords.")
    complete = all(status == "OK" for _, status in results)
    if complete:
        if os.environ.get("KENNET_REBOOT_PROMPT_EXTERNAL") != "1":
            _offer_reboot(ask)
    else:
        print("Reboot prompt skipped because setup has failed steps. Resolve them and rerun first-boot setup.")
    return complete


def _offer_reboot(ask: Callable[[str], str]) -> None:
    """Ask before rebooting after a fully successful first-boot setup."""
    answer = ask("Setup completed successfully. Reboot now? [y/N]: ")
    # Interactive terminals may wrap pasted input in bracketed-paste escape
    # sequences. Remove ANSI CSI controls before interpreting the confirmation.
    answer = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", answer).strip().lower()
    if answer not in {"y", "yes"}:
        print("Restart skipped. You can reboot later with: sudo reboot")
        return
    try:
        subprocess.run(["systemctl", "reboot"], check=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Setup is complete, but the reboot command failed: {exc}")
        return
    print("Reboot requested.")


def _prompt_primary_domain(ask: Callable[[str], str], default_domain: str = "") -> str:
    """Render a blue setup card and request the domain used for TLS."""
    from terminal_ui import BLUE, CYAN, RESET, detail_card

    example = default_domain or "panel.example.com"
    detail_card(
        "PRIMARY DOMAIN & TLS",
        [
            ("PURPOSE", "Secure the services on this VPS with a trusted TLS certificate."),
            ("DNS REQUIREMENT", "DNS-only A record must point to this VPS IPv4."),
            ("EXAMPLE", example),
        ],
        color=BLUE,
    )
    hint = f" {CYAN}Enter the domain already pointed to this VPS.{RESET}"
    if default_domain:
        hint += f" {CYAN}Press Enter to keep {default_domain}.{RESET}"
    print(hint)
    return ask(f"{BLUE}\033[1m  PRIMARY DOMAIN  {CYAN}❯ {RESET}")


def _verify_step(name: str, domain: str) -> bool:
    """Check active service state, so declined actions cannot be reported as ready."""
    units: dict[str, tuple[str, ...]] = {
        "Xray Core (VLESS / VMess / Trojan / Shadowsocks)": ("xray.service",),
        "Dropbear": ("kennet-dropbear.service",),
        "OpenVPN": ("kennet-openvpn-nat.service", "openvpn-server@server-tcp.service",
                    "openvpn-server@server-udp.service"),
        "UDP Custom": ("kennet-udp-custom.service",),
        "WireGuard": ("wg-quick@wg0.service",),
        "DNSTT tools, DNS router and endpoint manager": ("kennet-dnstt-router.service",),
    }
    if name == "Domain, TLS certificate, HAProxy / Nginx gateway":
        cert = Path(f"/etc/letsencrypt/live/{domain}")
        return ((cert / "fullchain.pem").is_file() and (cert / "privkey.pem").is_file()
                and _active("haproxy.service") and _active("nginx.service")
                and _active("kennet-websocket.service"))
    if name == "OpenSSH and account expiry":
        ssh = subprocess.run(["sshd", "-T"], capture_output=True, text=True,
                            check=False, timeout=5)
        pam = Path("/etc/pam.d/sshd")
        return (_active("ssh.service") and _active("kennet-account-expiry.timer")
                and ssh.returncode == 0 and "passwordauthentication yes" in ssh.stdout.lower()
                and pam.is_file() and "KEN-NET SSH DISTINCT-IP LIMIT" in pam.read_text(encoding="utf-8"))
    return all(_active(unit) for unit in units.get(name, ()))


def _active(unit: str) -> bool:
    result = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                            capture_output=True, check=False, timeout=5)
    return result.returncode == 0


def _verify_host_startup_units() -> tuple[bool, str]:
    """Do not call first-boot provisioning complete with failed enabled host units."""
    failed: list[str] = []
    for unit in ("systemd-networkd.service",):
        state = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True,
                               text=True, check=False, timeout=5)
        if state.returncode != 0 or state.stdout.strip() not in {
                "enabled", "enabled-runtime", "linked", "linked-runtime"}:
            continue
        active = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                                capture_output=True, check=False, timeout=5)
        if active.returncode != 0:
            failed.append(unit)
    if failed:
        return False, "Failed startup units: " + ", ".join(failed)
    return True, "Enabled network service is active; wait-online is a transient boot check."


def _public_ipv4() -> str | None:
    """Find the public IPv4 used for this VPS's default outbound route."""
    try:
        route = subprocess.run(["ip", "-o", "-4", "route", "get", "1.1.1.1"],
                               capture_output=True, text=True, check=False, timeout=5)
        route_output = route.stdout
    except (OSError, subprocess.SubprocessError):
        route_output = ""
    match = re.search(r"\bsrc\s+([0-9.]+)", route_output)
    if match:
        try:
            address = ipaddress.IPv4Address(match.group(1))
            if address.is_global:
                return str(address)
        except ipaddress.AddressValueError:
            pass
    try:
        with urlopen("https://api.ipify.org", timeout=8) as response:
            address = ipaddress.ip_address(response.read(64).decode("ascii").strip())
            return str(address) if isinstance(address, ipaddress.IPv4Address) and address.is_global else None
    except (OSError, ValueError, UnicodeError):
        return None


def _set_domain_after_dns_check(domain: str, public_ip: str | None, services_manager) -> None:
    try:
        lookup = subprocess.run(["getent", "ahostsv4", domain], capture_output=True,
                                text=True, check=False, timeout=8)
        addresses = sorted({line.split()[0] for line in lookup.stdout.splitlines() if line.split()})
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"DNS lookup failed for {domain}: {exc}. Add its A record, wait for propagation, then rerun setup.") from exc
    if not addresses:
        raise RuntimeError(f"No IPv4 A record found for {domain}. Add it, wait for propagation, then rerun setup.")
    if public_ip and public_ip not in addresses:
        raise RuntimeError(f"{domain} resolves to {', '.join(addresses)}, but this VPS is {public_ip}. Correct the DNS-only A record, wait for propagation, then rerun setup.")
    services_manager.set_domain(domain)


def _install_dropbear() -> None:
    import dropbear_manager
    dropbear_manager.install()


def _install_openvpn() -> None:
    import openvpn_manager
    openvpn_manager.install()


def _install_udp_custom() -> None:
    import udp_custom_manager
    udp_custom_manager.install()


def _install_wireguard() -> None:
    import wireguard_manager
    wireguard_manager.setup_server()


def _install_dnstt(domain: str) -> None:
    import dnstt_manager
    if not dnstt_manager.install_tools():
        raise RuntimeError("DNSTT tool installation was declined")
    dnstt_manager.configure_for_primary_domain(domain)
    dnstt_manager.install_router()


def main() -> int:
    from install_logging import live_subprocess_logging

    with live_subprocess_logging():
        try:
            return 0 if provision_all() else 1
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            print(f"First-boot setup stopped: {exc}")
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
