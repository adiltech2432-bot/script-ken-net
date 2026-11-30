#!/usr/bin/env python3
"""Manage isolated DNSTT endpoints and client profiles on a prepared Ubuntu VPS."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import date, timedelta
from pathlib import Path

ETC = Path("/etc/kennet-panel")
CONFIG = ETC / "dnstt-manager.json"
ROUTES = ETC / "dnstt-routes.json"
ACCOUNTS = ETC / "dnstt-accounts.json"
SYSTEMD = Path("/etc/systemd/system")
ACCOUNT_DIR = ETC / "dnstt"
MUX_UNIT = "kennet-dnstt-router.service"
NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{1,30}[A-Za-z0-9])$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
ADDR_RE = re.compile(r"^[A-Za-z0-9_.:\[\]-]+:[0-9]{1,5}$")


def _atomic(path: Path, content: str, mode=0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _run(args, env=None):
    result = subprocess.run(args, text=True, capture_output=True, check=False, env=env)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "command failed").strip())
    return result.stdout.strip()


def install_tools() -> bool:
    """Build the upstream DNSTT server and client into /usr/local/bin."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise RuntimeError("Run as root")
    import services_manager
    if not services_manager.confirm_action("Go may be installed if needed, then dnstt-server and dnstt-client will be built from the official source. Type YES: "):
        return False
    if not shutil.which("go"):
        _run(["apt-get", "update"])
        _run(["apt-get", "install", "-y", "golang-go"])
    env = os.environ.copy()
    env["GOBIN"] = "/usr/local/bin"
    # Fall back to VCS downloads for proxy errors such as the 403 reported on the test VPS.
    # Keep the Go checksum database enabled; only the module source route changes.
    env["GOPROXY"] = "https://proxy.golang.org|direct"
    _run(["go", "install", "www.bamsoftware.com/git/dnstt.git/dnstt-server@latest"], env=env)
    _run(["go", "install", "www.bamsoftware.com/git/dnstt.git/dnstt-client@latest"], env=env)
    for name in ("dnstt-server", "dnstt-client"):
        path = Path("/usr/local/bin") / name
        if not path.is_file():
            raise RuntimeError(f"Build completed without expected binary: {path}")
        os.chmod(path, 0o755)
    return True


def _read_json(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _configuration() -> dict:
    if not CONFIG.is_file():
        raise FileNotFoundError(f"DNSTT configuration is missing: {CONFIG}")
    config = _read_json(CONFIG, {})
    domain = str(config.get("base_domain", "")).strip().lower().rstrip(".")
    ns_host = str(config.get("nameserver_host", "")).strip().lower().rstrip(".")
    doh_url = str(config.get("doh_url", "")).strip()
    forward = str(config.get("forward_address", "127.0.0.1:443")).strip()
    if not DOMAIN_RE.fullmatch(domain) or not DOMAIN_RE.fullmatch(ns_host):
        raise ValueError("Set valid base_domain and nameserver_host in dnstt-manager.json")
    if ns_host == domain or ns_host.endswith("." + domain):
        raise ValueError("nameserver_host must be outside the delegated DNSTT zone")
    if not doh_url.startswith("https://") or any(c.isspace() for c in doh_url):
        raise ValueError("doh_url must be an HTTPS resolver URL")
    if not ADDR_RE.fullmatch(forward) or not 1 <= int(forward.rsplit(":", 1)[1]) <= 65535:
        raise ValueError("forward_address must be a valid host:port")
    binary = str(config.get("server_binary", "/usr/local/bin/dnstt-server"))
    if not Path(binary).is_absolute() or any(c.isspace() for c in binary) or not Path(binary).is_file():
        raise FileNotFoundError(f"DNSTT server binary is missing: {binary}")
    listen = str(config.get("dns_listen", "0.0.0.0:53"))
    if not ADDR_RE.fullmatch(listen) or not 1 <= int(listen.rsplit(":", 1)[1]) <= 65535:
        raise ValueError("dns_listen must be a valid host:port")
    return {**config, "base_domain": domain, "nameserver_host": ns_host,
            "doh_url": doh_url, "forward_address": forward, "server_binary": binary}


def configure() -> None:
    old = _read_json(CONFIG, {})
    try:
        import services_manager
        shared_domain = services_manager.state().get("domain", "")
    except (ImportError, OSError, ValueError):
        shared_domain = ""
    default_base = old.get("base_domain", shared_domain)
    values = {
        "base_domain": input(f"DNSTT base domain [{default_base}]: ").strip() or default_base,
        "nameserver_host": input(f"DNS nameserver hostname [{old.get('nameserver_host', '')}]: ").strip() or old.get("nameserver_host", ""),
        "doh_url": input(f"DoH URL [{old.get('doh_url', 'https://cloudflare-dns.com/dns-query')}]: ").strip() or old.get("doh_url", "https://cloudflare-dns.com/dns-query"),
        "forward_address": input(f"Server tunnel destination [{old.get('forward_address', '127.0.0.1:443')}]: ").strip() or old.get("forward_address", "127.0.0.1:443"),
        "server_binary": input(f"Path to dnstt-server [{old.get('server_binary', '/usr/local/bin/dnstt-server')}]: ").strip() or old.get("server_binary", "/usr/local/bin/dnstt-server"),
        "dns_listen": input(f"DNS listen address [{old.get('dns_listen', '0.0.0.0:53')}]: ").strip() or old.get("dns_listen", "0.0.0.0:53"),
    }
    if not DOMAIN_RE.fullmatch(values["base_domain"].lower().rstrip(".")):
        raise ValueError("Invalid DNSTT base domain")
    if not DOMAIN_RE.fullmatch(values["nameserver_host"].lower().rstrip(".")):
        raise ValueError("Invalid DNS nameserver hostname")
    if (values["nameserver_host"].lower().rstrip(".") == values["base_domain"].lower().rstrip(".")
            or values["nameserver_host"].lower().rstrip(".").endswith("." + values["base_domain"].lower().rstrip("."))):
        raise ValueError("Nameserver hostname must be outside the delegated tunnel zone")
    if not values["doh_url"].startswith("https://") or any(c.isspace() for c in values["doh_url"]):
        raise ValueError("DoH URL must begin with https://")
    if not Path(values["server_binary"]).is_absolute() or any(c.isspace() for c in values["server_binary"]) or not Path(values["server_binary"]).is_file():
        raise FileNotFoundError(f"DNSTT server binary not found: {values['server_binary']}")
    if not ADDR_RE.fullmatch(values["forward_address"]) or not 1 <= int(values["forward_address"].rsplit(":", 1)[1]) <= 65535:
        raise ValueError("forward_address must be host:port")
    if not ADDR_RE.fullmatch(values["dns_listen"]) or not 1 <= int(values["dns_listen"].rsplit(":", 1)[1]) <= 65535:
        raise ValueError("dns_listen must be host:port")
    values["base_domain"] = values["base_domain"].lower().rstrip(".")
    values["nameserver_host"] = values["nameserver_host"].lower().rstrip(".")
    _atomic(CONFIG, json.dumps(values, indent=2) + "\n")


def configure_for_primary_domain(primary_domain: str) -> dict[str, str]:
    """Derive the DNSTT zone and nameserver from the shared panel domain."""
    domain = primary_domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError("A valid primary domain is required to configure DNSTT")
    values = {
        "base_domain": f"dnstt.{domain}",
        "nameserver_host": f"ns1.{domain}",
        "doh_url": "https://cloudflare-dns.com/dns-query",
        "forward_address": "127.0.0.1:443",
        "server_binary": "/usr/local/bin/dnstt-server",
        "dns_listen": "0.0.0.0:53",
    }
    _atomic(CONFIG, json.dumps(values, indent=2) + "\n")
    return values


def _routes(config: dict) -> dict[str, int]:
    routes = _read_json(ROUTES, {"listen": "0.0.0.0:53", "routes": {}})
    if not isinstance(routes.get("routes"), dict):
        raise ValueError("DNSTT routes file has an invalid routes map")
    return routes


def _write_routes(config: dict, routes: dict) -> None:
    routes["listen"] = str(config.get("dns_listen", routes.get("listen", "0.0.0.0:53")))
    ETC.mkdir(parents=True, exist_ok=True, mode=0o755)
    os.chmod(ETC, 0o755)
    _atomic(ROUTES, json.dumps(routes, indent=2) + "\n", 0o644)
    # The router reads its own configuration; keep a single canonical copy.
    _atomic(ETC / "dnstt-router.json", json.dumps(routes, indent=2) + "\n", 0o644)


def _effective_dns_listen(config: dict) -> str:
    """Avoid wildcard UDP/53 conflicts with the systemd-resolved loopback stub."""
    listen = str(config.get("dns_listen", "0.0.0.0:53"))
    host, raw_port = listen.rsplit(":", 1)
    if host not in {"", "0.0.0.0", "::", "[::]"} or int(raw_port) != 53:
        return listen
    route = _run(["ip", "-o", "-4", "route", "get", "1.1.1.1"])
    match = re.search(r"\bsrc\s+([0-9.]+)", route)
    if not match:
        raise RuntimeError("Could not determine the VPS interface address for the DNSTT DNS listener")
    try:
        address = ipaddress.IPv4Address(match.group(1))
    except ipaddress.AddressValueError as exc:
        raise RuntimeError("The detected DNSTT listener address is not a valid IPv4 address") from exc
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise RuntimeError("The detected DNSTT listener address is not a usable interface address")
    return f"{address}:{raw_port}"


def install_router() -> None:
    """Install the DNS multiplexer service. Does not stop existing DNS services."""
    config = _configuration()
    if subprocess.run(["systemctl", "is-active", "--quiet", "server.service"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode == 0:
        raise RuntimeError("An existing server.service is active; migrate only on a separate test VPS to avoid disrupting it")
    effective_listen = _effective_dns_listen(config)
    if effective_listen != config.get("dns_listen"):
        config["dns_listen"] = effective_listen
        _atomic(CONFIG, json.dumps(config, indent=2) + "\n")
    source = Path(__file__).resolve().with_name("dnstt_mux.py")
    if not source.is_file():
        raise FileNotFoundError(f"Router source not found beside manager: {source}")
    app_dir = Path("/opt/kennet-panel")
    app_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    router_target = app_dir / "dnstt_mux.py"
    # The manager is installed in /opt/kennet-panel too, so source and target
    # are identical on normal installations. Avoid shutil's same-file error.
    if source.resolve() != router_target.resolve():
        shutil.copyfile(source, router_target)
    route_data = _routes(config)
    route_data["listen"] = str(config.get("dns_listen", "0.0.0.0:53"))
    _write_routes(config, route_data)
    unit = (
        "[Unit]\nDescription=Kennet DNSTT DNS router\nAfter=network-online.target\nWants=network-online.target\n\n"
        "[Service]\nType=simple\nUser=nobody\nGroup=nogroup\n"
        f"ExecStart=/usr/bin/python3 {app_dir}/dnstt_mux.py --config {ETC}/dnstt-router.json\n"
        "Restart=on-failure\nRestartSec=2\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n"
        "ProtectHome=true\nReadOnlyPaths=/etc/kennet-panel\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    unit_path = SYSTEMD / MUX_UNIT
    created_unit = not unit_path.exists()
    if not created_unit:
        existing_unit = unit_path.read_text(encoding="utf-8")
        if existing_unit != unit:
            raise FileExistsError(f"Refusing to replace a non-Ken-net unit: {unit_path}")
    else:
        _atomic(unit_path, unit, 0o644)
    try:
        _run(["systemctl", "daemon-reload"])
        active = subprocess.run(["systemctl", "is-active", "--quiet", MUX_UNIT],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode == 0
        if active:
            _run(["systemctl", "restart", MUX_UNIT])
        else:
            # A unit that has never been loaded is not in systemd's failed
            # state; reset-failed returns non-zero in that normal first-install
            # case. Treat cleanup as best-effort, then enable the new unit.
            subprocess.run(["systemctl", "reset-failed", MUX_UNIT],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)
            _run(["systemctl", "enable", "--now", MUX_UNIT])
        try:
            import services_manager
            services_manager.open_ports([("udp", int(config.get("dns_listen", "0.0.0.0:53").rsplit(":", 1)[1]))])
        except ImportError:
            pass
    except Exception:
        if created_unit:
            subprocess.run(["systemctl", "disable", "--now", MUX_UNIT], capture_output=True, check=False)
            unit_path.unlink(missing_ok=True)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        raise


def _account_unit(username: str, service_user: str, domain: str, port: int, keyfile: Path, config: dict) -> str:
    return (
        "[Unit]\nDescription=DNSTT account " + username + "\nAfter=network-online.target\nWants=network-online.target\n\n"
        f"[Service]\nType=simple\nUser={service_user}\nGroup={service_user}\n"
        f"ExecStart={config['server_binary']} -udp 127.0.0.1:{port} -privkey-file {keyfile} {domain} {config['forward_address']}\n"
        "Restart=on-failure\nRestartSec=2\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n"
        "ProtectHome=true\nCapabilityBoundingSet=\n\n[Install]\nWantedBy=multi-user.target\n"
    )


def _next_port(routes: dict) -> int:
    used = {int(p) for p in routes["routes"].values()}
    return next((port for port in range(5301, 65000) if port not in used), 0)


def add_account(username: str, local_port: int = 7000, days: int = 30, *, trial: bool = False, trial_minutes: int | None = None) -> tuple[Path, str]:
    if not NAME_RE.fullmatch(username):
        raise ValueError("Username must contain 3-32 letters, digits, or underscores")
    if not 1 <= int(local_port) <= 65535:
        raise ValueError("Client local port must be in 1..65535")
    if not 1 <= int(days) <= 3650:
        raise ValueError("Validity must be between 1 and 3650 days")
    config = _configuration()
    domain = f"{username.lower()}.{config['base_domain']}"
    if not DOMAIN_RE.fullmatch(domain):
        raise ValueError("Generated account domain is invalid")
    if not shutil.which("systemctl"):
        raise RuntimeError("systemd is required")
    routes = _routes(config)
    route_map = routes["routes"]
    accounts = _read_json(ACCOUNTS, {})
    if username in accounts or domain in route_map:
        raise ValueError("DNSTT username or domain already exists")
    if not Path("/etc/systemd/system").is_dir():
        raise RuntimeError("systemd unit directory is unavailable")
    if not (SYSTEMD / MUX_UNIT).is_file():
        raise RuntimeError("Install/start the DNSTT router before adding accounts")
    port = _next_port(routes)
    if not port:
        raise RuntimeError("No DNSTT backend ports are available")
    account_dir = ACCOUNT_DIR / username
    service_name = f"kennet-dnstt-{username}.service"
    service_user = f"kennet-dnstt-{username}"
    unit_path = SYSTEMD / service_name
    if unit_path.exists():
        raise FileExistsError(f"Refusing to replace an existing unit: {unit_path}")
    if subprocess.run(["systemctl", "is-active", "--quiet", MUX_UNIT],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode != 0:
        raise RuntimeError("DNSTT router must be active before adding accounts")
    if account_dir.exists():
        if account_dir.is_symlink() or not account_dir.is_dir():
            raise FileExistsError(f"Refusing to replace a non-directory DNSTT path: {account_dir}")
        service_active = subprocess.run(["systemctl", "is-active", "--quiet", service_name],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode == 0
        user_exists = subprocess.run(["id", "-u", service_user], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, check=False).returncode == 0
        if service_active or user_exists:
            raise FileExistsError(f"Orphan DNSTT data has an active service or system user; inspect before reusing {username}")
        # A previous interrupted create left data, but there is no account
        # record, route, unit, active process, or service user for this name.
        shutil.rmtree(account_dir)
    account_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    keyfile = account_dir / "server.key"
    pubfile = account_dir / "server.pub"
    user_created = False
    try:
        _run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
              "--shell", "/usr/sbin/nologin", service_user])
        user_created = True
        service_gid = int(_run(["id", "-g", service_user]))
        ACCOUNT_DIR.mkdir(parents=True, exist_ok=True, mode=0o711)
        os.chmod(ACCOUNT_DIR, 0o711)
        os.chown(account_dir, 0, service_gid)
        os.chmod(account_dir, 0o750)
        _run([config["server_binary"], "-gen-key", "-privkey-file", str(keyfile), "-pubkey-file", str(pubfile)])
        os.chmod(keyfile, 0o640)
        os.chown(keyfile, 0, service_gid)
        os.chmod(pubfile, 0o644)
        unit = _account_unit(username, service_user, domain, port, keyfile, config)
        _atomic(unit_path, unit, 0o644)
        _run(["systemctl", "daemon-reload"])
        _run(["systemctl", "enable", "--now", service_name])
        route_map[domain] = port
        _write_routes(config, routes)
        _run(["systemctl", "restart", MUX_UNIT])
        accounts[username] = {"domain": domain, "port": port, "service": service_name,
                              "service_user": service_user,
                              "key_dir": str(account_dir), "local_port": int(local_port),
                              "expires_at": __import__("services_manager").expiry_timestamp(days, trial_minutes=trial_minutes if trial else None),
                              "trial": trial}
        _atomic(ACCOUNTS, json.dumps(accounts, indent=2) + "\n")
    except Exception:
        route_map.pop(domain, None)
        try:
            _write_routes(config, routes)
            subprocess.run(["systemctl", "disable", "--now", service_name], capture_output=True, check=False)
            unit_path.unlink(missing_ok=True)
            shutil.rmtree(account_dir, ignore_errors=True)
            if user_created:
                subprocess.run(["userdel", service_user], capture_output=True, check=False)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
        except OSError:
            pass
        raise
    client_dir = account_dir / "client"
    client_dir.mkdir(mode=0o755)
    shutil.copyfile(pubfile, client_dir / "server.pub")
    os.chmod(client_dir / "server.pub", 0o644)
    profile = client_dir / "client.txt"
    public_key = pubfile.read_text(encoding="utf-8").strip()
    text = (
        f"DNSTT endpoint: {domain}\n"
        f"Resolver: {config['doh_url']}\n"
        f"Server public key: {public_key}\n\n"
        "Security note: vanilla DNSTT authenticates the server, not the client. Anyone with these connection details can use this endpoint.\n"
        "Client command (use the included server.pub file):\n"
        f"dnstt-client -doh {config['doh_url']} -pubkey-file server.pub {domain} 127.0.0.1:{local_port}\n"
    )
    _atomic(profile, text, 0o600)
    import services_manager
    services_manager.install_expiry_timer()
    records = (
        f"DNS records to add for {domain}:\n"
        f"  NS  {domain}.  -> {config['nameserver_host']}.\n"
        f"  A/AAAA {config['nameserver_host']}. -> this VPS public address\n"
        "The nameserver must be authoritative for the delegated account zone and UDP/53 must reach the router.\n"
    )
    return profile, records


def list_accounts() -> dict:
    return _read_json(ACCOUNTS, {})


def account_details(username: str) -> dict:
    accounts = list_accounts()
    if username not in accounts:
        raise ValueError("DNSTT account not found")
    return dict(accounts[username])


def renew_account(username: str, days: int) -> None:
    if not NAME_RE.fullmatch(username) or not 1 <= int(days) <= 3650:
        raise ValueError("Invalid username or validity period")
    accounts = list_accounts()
    if username not in accounts:
        raise ValueError("DNSTT account not found")
    accounts[username]["expires_at"] = (date.today() + timedelta(days=int(days))).isoformat()
    accounts[username]["trial"] = False
    _atomic(ACCOUNTS, json.dumps(accounts, indent=2) + "\n")


def purge_expired(today: date | None = None) -> list[str]:
    today = today or date.today()
    accounts = list_accounts()
    expired = [name for name, record in accounts.items()
               if record.get("expires_at") and __import__("services_manager").expiry_reached(record["expires_at"]) ]
    for name in expired:
        remove_account(name)
    return expired


def remove_account(username: str) -> None:
    if not NAME_RE.fullmatch(username):
        raise ValueError("Invalid username")
    config = _configuration()
    accounts = _read_json(ACCOUNTS, {})
    if username not in accounts:
        raise ValueError("DNSTT account not found")
    record = accounts[username]
    service_name = record["service"]
    _run(["systemctl", "disable", "--now", service_name])
    old_routes = _routes(config)
    old_value = old_routes["routes"].pop(record["domain"], None)
    try:
        _write_routes(config, old_routes)
        _run(["systemctl", "restart", MUX_UNIT])
        (SYSTEMD / service_name).unlink(missing_ok=True)
        _run(["systemctl", "daemon-reload"])
        shutil.rmtree(record["key_dir"])
        subprocess.run(["userdel", record.get("service_user", f"kennet-dnstt-{username}")],
                       capture_output=True, check=False)
        del accounts[username]
        _atomic(ACCOUNTS, json.dumps(accounts, indent=2) + "\n")
    except Exception:
        if old_value is not None:
            old_routes["routes"][record["domain"]] = old_value
            _write_routes(config, old_routes)
            subprocess.run(["systemctl", "restart", MUX_UNIT], capture_output=True, check=False)
        subprocess.run(["systemctl", "enable", "--now", service_name], capture_output=True, check=False)
        raise


def menu() -> None:
    import terminal_ui
    import services_manager
    while True:
        terminal_ui.option_cards("DNSTT ACCOUNT MANAGER", [("01", "Install tools / router"),
            ("02", "Configure DNS domain"), ("03", "Router status"),
            ("04", "Create endpoint"), ("05", "Renew endpoint"), ("06", "Delete endpoint"),
            ("07", "Create trial endpoint"), ("08", "List endpoints"),
            ("09", "Endpoint status"), ("10", "Endpoint details"), ("00", "Return")])
        choice = input("Select: ").strip()
        try:
            if choice in {"0", "00"}:
                return
            if choice == "1":
                  tools_ready = all(Path("/usr/local/bin", name).is_file()
                                    for name in ("dnstt-server", "dnstt-client"))
                  if tools_ready:
                      install_router()
                      print("DNSTT DNS router installed and running.")
                  elif install_tools():
                      print("Installed dnstt-server and dnstt-client. Next choose 02 to configure the DNS zone, then 01 again to install the router.")
            elif choice == "2":
                configure()
                print(f"Configuration saved: {CONFIG}")
            elif choice == "3":
                result = subprocess.run(["systemctl", "is-active", MUX_UNIT], capture_output=True, text=True)
                print("DNSTT router:", result.stdout.strip() or "inactive")
            elif choice in {"4", "7"}:
                trial = choice == "7"
                username = "trial" + __import__("secrets").token_hex(3) if trial else input("Username: ").strip()
                trial_minutes = __import__("services_manager").prompt_trial_minutes() if trial else None
                days = 1 if trial else int(input("Validity in days [30]: ").strip() or "30")
                try:
                    port = int(input("Local client port [7000]: ").strip() or "7000")
                except ValueError:
                    print("Invalid port")
                    continue
                profile, records = add_account(username, port, days, trial=trial, trial_minutes=trial_minutes)
                account = account_details(username)
                client_text = profile.read_text(encoding="utf-8")
                pubkey = next((line.partition(":")[2].strip() for line in client_text.splitlines() if line.startswith("Server public key:")), "")
                command = next((line for line in client_text.splitlines() if line.startswith("dnstt-client ")), "")
                terminal_ui.detail_card("DNSTT ACCOUNT", [("Username", username), ("Endpoint", account["domain"]),
                    ("DNS resolver", next((line.partition(":")[2].strip() for line in client_text.splitlines() if line.startswith("Resolver:")), "")),
                    ("Server public key", pubkey), ("Local tunnel port", port),
                    ("Valid until", account["expires_at"]), ("Client command", command),
                    ("Profile file", profile)], note="DNSTT does not authenticate clients; protect these connection details.\n" + records)
            elif choice == "5":
                username = terminal_ui.select_account("DNSTT", sorted(list_accounts()))
                if username is None: continue
                days = int(input("Extend validity by days [30]: ").strip() or "30")
                renew_account(username, days)
                print("Endpoint renewed.")
            elif choice == "6":
                username = terminal_ui.select_account("DNSTT", sorted(list_accounts()))
                if username is None: continue
                if input(f"Endpoint {username} will stop for everyone using it. Type YES: ").strip() == "YES":
                    remove_account(username)
                    print("Tunnel stopped; key and service removed.")
            elif choice == "8":
                purge_expired()
                accounts = list_accounts()
                rows = []
                for username, record in sorted(accounts.items()):
                    result = subprocess.run(["systemctl", "is-active", record["service"]], capture_output=True, text=True)
                    running = result.stdout.strip() == "active"
                    rows.append({"name": username, "connection": "RUNNING" if running else "OFFLINE",
                        "status": terminal_ui.expiry_status(record.get("expires_at")),
                        "expires": record.get("expires_at", "unknown"),
                        "details": f"{record.get('domain', 'unknown')} · endpoint service state; clients are not attributable"})
                for record in services_manager.expired_accounts("dnstt"):
                    if record.get("username") not in accounts:
                        rows.append({"name": record.get("username", "?"), "connection": "OFFLINE", "status": "EXPIRED",
                            "expires": record.get("expires_at", "unknown"), "details": "Endpoint revoked automatically"})
                terminal_ui.account_roster("DNSTT ENDPOINTS", rows,
                    note="RUNNING describes the endpoint service, not a count of connected client devices.")
            elif choice == "9":
                accounts = sorted(list_accounts().items())
                rows = []
                for username, record in accounts:
                    result = subprocess.run(["systemctl", "is-active", record["service"]], capture_output=True, text=True)
                    rows.append({"name": username, "connection": "RUNNING" if result.stdout.strip() == "active" else "OFFLINE",
                        "status": terminal_ui.expiry_status(record.get("expires_at")),
                        "expires": record.get("expires_at", "unknown"),
                        "details": "DNSTT endpoint service; client sessions are not countable"})
                terminal_ui.account_roster("DNSTT ENDPOINT STATUS", rows,
                    note="DNSTT does not authenticate clients, so per-user connected-device counts are unavailable.")
            elif choice == "10":
                username = terminal_ui.select_account("DNSTT", sorted(list_accounts()))
                if username is None: continue
                account = account_details(username)
                profile = Path(account["key_dir"]) / "client" / "client.txt"
                content = profile.read_text(encoding="utf-8")
                pubkey = next((line.partition(":")[2].strip() for line in content.splitlines() if line.startswith("Server public key:")), "")
                command = next((line for line in content.splitlines() if line.startswith("dnstt-client ")), "")
                resolver = next((line.partition(":")[2].strip() for line in content.splitlines() if line.startswith("Resolver:")), "")
                terminal_ui.detail_card("DNSTT ACCOUNT", [
                    ("Remarks", username), ("Endpoint", account.get("domain", "unknown")),
                    ("DNS resolver", resolver), ("DNS port", "53/UDP"),
                    ("Server public key", pubkey), ("Local tunnel port", account.get("local_port", "unknown")),
                    ("Valid until", account.get("expires_at", "unknown")),
                    ("Client command", command), ("Profile file", profile),
                ], note="DNSTT does not authenticate clients; anyone with these endpoint details can connect.")
            else:
                print("Invalid selection")
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            print(f"Could not complete the operation: {exc}")
