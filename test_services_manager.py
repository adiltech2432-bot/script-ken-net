import base64
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

import services_manager as services
from unittest.mock import patch
from types import SimpleNamespace


class ServiceManagerTests(unittest.TestCase):
    def test_trial_expiry_supports_minute_precision_and_range(self):
        start = services.dt.datetime(2026, 11, 18, 12, 0, 0)
        with patch.object(services.dt, "datetime") as clock:
            clock.now.return_value = start
            clock.timedelta = services.dt.timedelta
            value = services.expiry_timestamp(trial_minutes=1440)
        self.assertEqual(value, "2026-11-19T12:00:00")
        self.assertFalse(services.expiry_reached(value, start))
        self.assertTrue(services.expiry_reached(value, start + services.dt.timedelta(days=1)))
        with self.assertRaises(ValueError):
            services.expiry_timestamp(trial_minutes=1441)

    def test_date_expiry_is_at_midnight_on_displayed_date(self):
        from datetime import datetime

        self.assertFalse(services.expiry_reached("2026-11-24", datetime(2026, 11, 23, 23, 59, 59)))
        self.assertTrue(services.expiry_reached("2026-11-24", datetime(2026, 11, 24, 0, 0, 0)))

    def test_ssh_trial_uses_day_after_exact_expiry_for_linux_account(self):
        record = {"domain": "", "accounts": {}}
        with patch.object(services, "expiry_timestamp", return_value="2026-11-18T03:09:48"), \
             patch.object(services.subprocess, "run", return_value=SimpleNamespace(returncode=1)), \
             patch.object(services, "_run") as run, \
             patch.object(services, "state", return_value=record), \
             patch.object(services, "_atomic"), \
             patch.object(services, "install_expiry_timer"):
            services.ssh_add("trialuser", 1, trial=True, trial_minutes=10, password="correct-horse")

        self.assertEqual(run.call_args_list[0].args[0], [
            "useradd", "--create-home", "--shell", "/bin/sh", "--expiredate", "2026-11-19", "trialuser"
        ])
        self.assertEqual(record["accounts"]["trialuser"]["expires_at"], "2026-11-18T03:09:48")
        self.assertEqual(record["accounts"]["trialuser"]["password"], "correct-horse")

    def test_ssh_add_removes_partial_user_when_useradd_fails(self):
        def fail_useradd(command, *_args, **_kwargs):
            if command[0] == "useradd":
                raise RuntimeError("useradd failed while creating the home directory")

        with patch.object(services.subprocess, "run", side_effect=[
            SimpleNamespace(returncode=1),
            SimpleNamespace(returncode=0),
            SimpleNamespace(returncode=0),
        ]) as run, patch.object(services, "_run", side_effect=fail_useradd):
            with self.assertRaisesRegex(RuntimeError, "home directory"):
                services.ssh_add("partialuser", 1, password="secure-pass-123", max_ips=0)

        self.assertEqual(run.call_args_list[-1].args[0], ["userdel", "-r", "partialuser"])

    def test_ssh_details_render_saved_password_in_active_connection_lines(self):
        import terminal_ui

        record = {"username": "alice", "protocol": "ssh", "expires_at": "2026-12-31",
                  "password": "saved-pass-123", "max_ips": 1}
        shown = {}
        fields = [
            ("Username", "alice"),
            ("Link SSH WebSocket", "it.confighc.site:80@alice:saved-pass-123"),
            ("Link SSH TLS endpoint", "it.confighc.site:443@alice:saved-pass-123"),
            ("Link UDP Custom", "it.confighc.site:1-65535@alice:saved-pass-123"),
        ]
        with patch.object(services, "account_details", return_value=record), \
             patch.object(services, "_ssh_account_fields", return_value=fields) as build_fields, \
             patch.object(terminal_ui, "detail_card", side_effect=lambda _title, rows, **_kw: shown.update(rows=rows)), \
             patch.object(terminal_ui, "copy_prompt") as copy_prompt:
            services.show_account_details("ssh", "alice")

        build_fields.assert_called_once_with("alice", record, password="saved-pass-123")
        self.assertEqual(shown["rows"], fields)
        copy_prompt.assert_called_once_with([
            ("SSH WebSocket", "it.confighc.site:80@alice:saved-pass-123"),
            ("SSH TLS endpoint", "it.confighc.site:443@alice:saved-pass-123"),
            ("UDP Custom", "it.confighc.site:1-65535@alice:saved-pass-123"),
        ])

    def test_ssh_connection_lines_use_requested_host_port_user_password_format(self):
        import gateway_manager
        import udp_custom_manager
        import dnstt_manager
        import openvpn_manager

        def command_result(command, **_kwargs):
            return SimpleNamespace(returncode=0, stdout="port 22\n" if command[0] == "sshd" else "")

        with patch.object(services, "state", return_value={"domain": "it.confighc.site"}), \
             patch.object(services, "_server_public_ip", return_value="203.0.113.10"), \
             patch.object(services, "ssh_session_sources", return_value={}), \
             patch.object(services.subprocess, "run", side_effect=command_result), \
             patch.object(gateway_manager, "is_ready", return_value=(True, "")), \
             patch.object(gateway_manager, "websocket_bridge_ready", return_value=(True, "")), \
             patch.object(udp_custom_manager, "ready", return_value=(True, "")), \
             patch.object(dnstt_manager, "CONFIG", SimpleNamespace(read_text=lambda **_kw: "{}")), \
             patch.object(dnstt_manager, "list_accounts", return_value={}), \
             patch.object(openvpn_manager, "_account_state", return_value={"accounts": {}}):
            fields = services._ssh_account_fields("alice", {"expires_at": "2099-12-31"}, "secret123")

        values = dict(fields)
        self.assertEqual(values["Link SSH WebSocket"], "it.confighc.site:80@alice:secret123")
        self.assertEqual(values["Link SSH TLS endpoint"], "it.confighc.site:443@alice:secret123")
        self.assertEqual(values["Link UDP Custom"], "it.confighc.site:1-65535@alice:secret123")

    def test_ssh_password_reset_persists_new_password_for_details(self):
        record = {"username": "alice", "protocol": "ssh", "expires_at": "2099-12-31"}
        data = {"accounts": {"alice": record}}
        with patch.object(services, "ssh_list", return_value=["alice"]), \
             patch.object(services, "account_details", return_value=record), \
             patch.object(services, "state", return_value=data), \
             patch.object(services, "expiry_reached", return_value=False), \
             patch.object(services.secrets, "choice", return_value="x"), \
             patch.object(services, "_atomic") as atomic, \
             patch.object(services, "_run") as run:
            password = services.ssh_reset_password("alice")

        self.assertEqual(password, "x" * 24)
        self.assertEqual(record["password"], password)
        atomic.assert_called_once_with(services.STATE, json.dumps(data, indent=2) + "\n")
        run.assert_called_once_with(["chpasswd"], f"alice:{password}\n")

    def test_ssh_session_counts_are_per_account_tcp_sessions(self):
        sockets = """ESTAB 0 0 192.0.2.10:22 198.51.100.7:41001 users:((\"sshd\",pid=120,fd=3))
ESTAB 0 0 192.0.2.10:22 198.51.100.7:41002 users:((\"sshd\",pid=121,fd=3))
ESTAB 0 0 192.0.2.10:22 198.51.100.8:41003 users:((\"sshd\",pid=122,fd=3))
"""
        processes = """alice 120 sshd: alice@notty
alice 121 sshd: alice@pts/0
bob 122 sshd: bob@notty
"""
        def run(command, **_kwargs):
            return SimpleNamespace(stdout=sockets if command[0] == "ss" else processes)

        with patch.object(services, "ssh_list", return_value=["alice", "bob"]), \
             patch.object(services.subprocess, "run", side_effect=run):
            counts = services.ssh_session_counts()
            sources = services.ssh_session_ips()

        self.assertEqual(counts, {"alice": 2, "bob": 1})
        self.assertEqual(sources, {"alice": ["198.51.100.7"], "bob": ["198.51.100.8"]})

    def test_ssh_sessions_accept_priv_and_net_process_titles_but_ignore_master(self):
        sockets = '''ESTAB 0 0 192.0.2.10:22 198.51.100.7:41001 users:("sshd",pid=120,fd=3)
ESTAB 0 0 192.0.2.10:22 198.51.100.7:41002 users:("sshd",pid=121,fd=3)
ESTAB 0 0 192.0.2.10:22 198.51.100.8:41003 users:("sshd",pid=122,fd=3)
'''
        processes = '''alice 120 sshd: alice [priv]
alice 121 sshd: alice [net]
root 122 /usr/sbin/sshd -D [listener] 0 of 10-100 startups
'''

        def run(command, **_kwargs):
            return SimpleNamespace(stdout=sockets if command[0] == "ss" else processes)

        with patch.object(services, "ssh_list", return_value=["alice"]), \
             patch.object(services.subprocess, "run", side_effect=run):
            self.assertEqual(services.ssh_session_counts(), {"alice": 2})

    def test_expiry_purge_locks_and_removes_expired_ssh_account_and_archives_it(self):
        from datetime import date, timedelta
        from pathlib import Path

        old = (date.today() - timedelta(days=1)).isoformat()
        data = {"accounts": {"alice": {"protocol": "ssh", "expires_at": old, "max_ips": 2}}}
        with patch.object(services, "state", return_value=data), \
             patch.object(services, "_expire_linux_user") as expire_user, \
             patch.object(services, "_archive_expired") as archive, \
             patch.object(services, "_atomic") as atomic, \
             patch("wireguard_manager.list_peers", return_value={}), \
             patch("wireguard_manager.purge_expired", return_value=[]), \
             patch("dnstt_manager.list_accounts", return_value={}), \
             patch("dnstt_manager.purge_expired", return_value=[]), \
             patch("openvpn_manager._account_state", return_value={"accounts": {}}), \
             patch("openvpn_manager.purge_expired", return_value=[]):
            expired = services.purge_expired()

        self.assertEqual(expired, ["alice"])
        expire_user.assert_called_once_with("alice")
        archive.assert_called_once_with("ssh", "alice", data["accounts"].get("alice", {"protocol": "ssh", "expires_at": old, "max_ips": 2}))
        self.assertFalse(data["accounts"])
        self.assertEqual(atomic.call_args.args[0], services.STATE)

    def test_expiry_purge_recovers_and_deletes_legacy_ssh_account_from_shadow_expiry(self):
        from datetime import date

        data = {"accounts": {"alice": {"protocol": "ssh", "max_ips": 1}}}
        with patch.object(services, "state", return_value=data), \
             patch.object(services, "_linux_account_expiry", return_value=date(2026, 11, 20)), \
             patch.object(services, "_expire_linux_user") as expire_user, \
             patch.object(services, "_archive_expired") as archive, \
             patch.object(services, "_atomic"), \
             patch("wireguard_manager.list_peers", return_value={}), \
             patch("wireguard_manager.purge_expired", return_value=[]), \
             patch("dnstt_manager.list_accounts", return_value={}), \
             patch("dnstt_manager.purge_expired", return_value=[]), \
             patch("openvpn_manager._account_state", return_value={"accounts": {}}), \
             patch("openvpn_manager.purge_expired", return_value=[]):
            expired = services.purge_expired(today=date(2026, 11, 20))

        self.assertEqual(expired, ["alice"])
        expire_user.assert_called_once_with("alice")
        archive.assert_called_once_with("ssh", "alice", {
            "protocol": "ssh", "max_ips": 1, "expires_at": "2026-11-19"
        })
        self.assertNotIn("alice", data["accounts"])

    def test_expiry_purge_reconciles_future_legacy_shadow_expiry_without_deleting(self):
        from datetime import date

        data = {"accounts": {"bob": {"protocol": "ssh", "max_ips": 1}}}
        with patch.object(services, "state", return_value=data), \
             patch.object(services, "_linux_account_expiry", return_value=date(2026, 11, 22)), \
             patch.object(services, "_expire_linux_user") as expire_user, \
             patch.object(services, "_archive_expired"), \
             patch.object(services, "_atomic"), \
             patch("wireguard_manager.list_peers", return_value={}), \
             patch("wireguard_manager.purge_expired", return_value=[]), \
             patch("dnstt_manager.list_accounts", return_value={}), \
             patch("dnstt_manager.purge_expired", return_value=[]), \
             patch("openvpn_manager._account_state", return_value={"accounts": {}}), \
             patch("openvpn_manager.purge_expired", return_value=[]):
            expired = services.purge_expired(today=date(2026, 11, 20))

        self.assertEqual(expired, [])
        expire_user.assert_not_called()
        self.assertEqual(data["accounts"]["bob"]["expires_at"], "2026-11-21")

    def test_expiry_purge_keeps_legacy_account_without_finite_shadow_expiry(self):
        from datetime import date

        data = {"accounts": {"permanent": {"protocol": "ssh", "max_ips": 0}}}
        with patch.object(services, "state", return_value=data), \
             patch.object(services, "_linux_account_expiry", return_value=None), \
             patch.object(services, "_expire_linux_user") as expire_user, \
             patch.object(services, "_archive_expired"), \
             patch.object(services, "_atomic"), \
             patch("wireguard_manager.list_peers", return_value={}), \
             patch("wireguard_manager.purge_expired", return_value=[]), \
             patch("dnstt_manager.list_accounts", return_value={}), \
             patch("dnstt_manager.purge_expired", return_value=[]), \
             patch("openvpn_manager._account_state", return_value={"accounts": {}}), \
             patch("openvpn_manager.purge_expired", return_value=[]):
            expired = services.purge_expired(today=date(2026, 11, 20))

        self.assertEqual(expired, [])
        expire_user.assert_not_called()
        self.assertIn("permanent", data["accounts"])

    def test_expiry_timer_checks_accounts_every_five_seconds(self):
        captured = {}

        def remember(path, contents, mode=0o600):
            captured[str(path)] = contents

        with patch.object(services, "_atomic", side_effect=remember), patch.object(services, "_run"):
            services.install_expiry_timer()

        timer = next(text for path, text in captured.items() if path.endswith("kennet-account-expiry.timer"))
        self.assertIn("OnBootSec=5s", timer)
        self.assertIn("OnUnitInactiveSec=5s", timer)
        self.assertIn("OnCalendar=*-*-* 00:00:00", timer)

    def test_account_roster_does_not_show_expired_archive_by_default(self):
        with patch.object(services, "state", return_value={"accounts": {}}), \
             patch.object(services, "expired_accounts", return_value=[{
                 "protocol": "ssh", "username": "expired-user", "expires_at": "2026-11-23"
             }]):
            self.assertEqual(services.account_roster_rows("ssh", ["expired-user"]), [])
            rows = services.account_roster_rows("ssh", ["expired-user"], include_expired=True)

        self.assertEqual([row["name"] for row in rows], ["expired-user"])

    def test_strict_expiry_cleanup_reports_protocol_manager_failures(self):
        data = {"accounts": {}}
        with patch.object(services, "state", return_value=data), \
             patch("wireguard_manager.list_peers", return_value={}), \
             patch("wireguard_manager.purge_expired", side_effect=RuntimeError("wireguard cleanup failed")), \
             patch("dnstt_manager.list_accounts", return_value={}), \
             patch("dnstt_manager.purge_expired", return_value=[]) as dnstt_purge, \
             patch("openvpn_manager._account_state", return_value={"accounts": {}}), \
             patch("openvpn_manager.purge_expired", return_value=[]) as openvpn_purge, \
             self.assertRaisesRegex(RuntimeError, "wireguard cleanup failed"):
            services.purge_expired(strict=True)
        dnstt_purge.assert_called_once()
        openvpn_purge.assert_called_once()

    def test_strict_cleanup_continues_other_protocols_when_xray_config_cannot_be_updated(self):
        data = {"accounts": {
            "alice": {"protocol": "ssh", "expires_at": "2020-01-01"},
            "xray-user": {"protocol": "vless", "expires_at": "2020-01-01"},
        }}
        with patch.object(services, "state", return_value=data), \
             patch.object(services, "expiry_reached", return_value=True), \
             patch.object(services, "_expire_linux_user") as expire_user, \
             patch.object(services, "get_xray_config", side_effect=RuntimeError("invalid Xray config")), \
             patch.object(services, "_archive_expired") as archive, \
             patch.object(services, "_atomic"), \
             patch("wireguard_manager.list_peers", return_value={}), \
             patch("wireguard_manager.purge_expired", return_value=[]), \
             patch("dnstt_manager.list_accounts", return_value={}), \
             patch("dnstt_manager.purge_expired", return_value=[]), \
             patch("openvpn_manager._account_state", return_value={"accounts": {}}), \
             patch("openvpn_manager.purge_expired", return_value=[]), \
             self.assertRaisesRegex(RuntimeError, "invalid Xray config"):
            services.purge_expired(strict=True)

        expire_user.assert_called_once_with("alice")
        archive.assert_called_once_with("ssh", "alice", {"protocol": "ssh", "expires_at": "2020-01-01"})
        self.assertNotIn("alice", data["accounts"])
        self.assertIn("xray-user", data["accounts"])

    def test_expired_linux_login_is_locked_and_sessions_are_terminated_before_deletion(self):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(services.subprocess, "run", side_effect=run), \
             patch.object(services.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"):
            services._expire_linux_user("alice")

        commands = [command for command, _kwargs in calls]
        self.assertEqual(commands, [
            ["id", "-u", "alice"], ["usermod", "--lock", "alice"],
            ["chage", "--expiredate", "0", "alice"],
            ["loginctl", "terminate-user", "alice"], ["pkill", "-KILL", "-u", "alice"],
            ["userdel", "-r", "alice"],
        ])
        self.assertTrue(all(kwargs.get("check") is True for _command, kwargs in calls[1:3] + calls[-1:]))

    def test_ssh_password_prompt_accepts_four_characters_without_confirmation(self):
        with patch.object(services.getpass, "getpass", return_value="1234") as prompt:
            self.assertEqual(services._prompt_ssh_password(), "1234")
        prompt.assert_called_once_with("Password (input hidden): ")

    def test_xray_installer_validates_and_activates_service(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(services, "XRAY_CONFIG", __import__("pathlib").Path(temp) / "config.json"), \
             patch("builtins.input", return_value="YES"), patch.object(services.shutil, "which", return_value="/usr/bin/xray"), \
             patch.object(services, "_run") as run, patch.object(services.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as subprocess_run:
            services.xray_install()
        self.assertTrue(any(call.args[0] == ["systemctl", "enable", "xray"] for call in run.mock_calls))
        # Creating the loopback-only stats API changes Xray's config, so the
        # installer must restart the daemon to load it (restart also starts a
        # stopped unit).
        self.assertTrue(any(call.args[0] == ["systemctl", "restart", "xray"] for call in run.mock_calls))
        self.assertIn("-test", subprocess_run.call_args_list[0].args[0])

    def test_xray_installer_repairs_empty_outbounds_and_restarts_service(self):
        from pathlib import Path

        initial = {"log": {"loglevel": "warning"}, "inbounds": [{"tag": "keep-me"}],
                   "outbounds": [], "routing": {"rules": []}}
        with tempfile.TemporaryDirectory() as temp, patch.object(services, "XRAY_CONFIG", Path(temp) / "config.json"), \
             patch("builtins.input", return_value="YES"), patch.object(services.shutil, "which", return_value="/usr/bin/xray"), \
             patch.object(services, "_run") as run, patch.object(services.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
            services.XRAY_CONFIG.write_text(json.dumps(initial))
            services.xray_install()
            saved = json.loads(services.XRAY_CONFIG.read_text())

        self.assertEqual(saved["outbounds"], [{"protocol": "freedom", "tag": "direct"}])
        self.assertEqual(saved["inbounds"][0], initial["inbounds"][0])
        api_inbound = next(item for item in saved["inbounds"] if item.get("tag") == "kennet-api")
        self.assertEqual(api_inbound["listen"], "127.0.0.1")
        self.assertEqual(api_inbound["protocol"], "dokodemo-door")
        self.assertEqual(saved["api"]["tag"], "kennet-api")
        self.assertEqual(saved["routing"]["rules"][0]["outboundTag"], saved["api"]["tag"])
        self.assertIn(["systemctl", "restart", "xray"], [call.args[0] for call in run.mock_calls])

    def test_xray_stats_repairs_legacy_invalid_api_outbound_idempotently(self):
        config = {
            "inbounds": [{"tag": "api", "protocol": "dokodemo-door", "listen": "127.0.0.1",
                          "port": 10085, "settings": {"address": "127.0.0.1"}}],
            "outbounds": [{"tag": "api", "protocol": "api"}, {"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
        }

        self.assertTrue(services._ensure_xray_online_stats(config))
        self.assertEqual(config["outbounds"], [{"tag": "direct", "protocol": "freedom"}])
        self.assertEqual(config["api"]["tag"], "api")
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], config["api"]["tag"])
        self.assertFalse(any(item.get("protocol") == "api" for item in config["outbounds"]))
        self.assertFalse(services._ensure_xray_online_stats(config))

    def test_xray_stats_repairs_freedom_api_loop_without_restarting_to_itself(self):
        config = {
            "api": {"tag": "kennet-api", "services": ["StatsService"]},
            "inbounds": [{"tag": "kennet-api", "protocol": "dokodemo-door", "listen": "127.0.0.1",
                          "port": 10086, "settings": {"address": "127.0.0.1"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "api", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["kennet-api"], "outboundTag": "api"}]},
        }

        self.assertTrue(services._ensure_xray_online_stats(config))
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], "kennet-api")
        self.assertFalse(any(item.get("tag") == config["api"]["tag"] for item in config["outbounds"]))
        self.assertFalse(services._ensure_xray_online_stats(config))

    def test_xray_stats_avoids_api_tag_collision_and_preserves_custom_outbound(self):
        custom = {"tag": "kennet-api", "protocol": "socks", "settings": {"servers": []}}
        config = {
            "api": {"tag": "kennet-api", "services": ["StatsService"]},
            "inbounds": [{"tag": "kennet-api-in", "protocol": "dokodemo-door", "listen": "127.0.0.1",
                          "port": 10086, "settings": {"address": "127.0.0.1"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}, custom.copy()],
            "routing": {"rules": [{"type": "field", "inboundTag": ["kennet-api-in"], "outboundTag": "kennet-api"}]},
        }

        self.assertTrue(services._ensure_xray_online_stats(config))
        self.assertEqual(config["outbounds"][1], custom)
        self.assertEqual(config["api"]["tag"], "kennet-api-service")
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], "kennet-api-service")
        self.assertFalse(services._ensure_xray_online_stats(config))

    def test_xray_add_normalizes_display_protocol_and_username_before_validation(self):
        import gateway_manager

        config = {"inbounds": []}
        state = {"domain": "vpn.example.com", "accounts": {}}
        with patch.object(services, "state", return_value=state), \
             patch.object(services, "get_xray_config", return_value=config), \
             patch.object(services.Path, "is_file", return_value=True), \
             patch.object(gateway_manager, "is_ready", return_value=(True, "ready")), \
             patch.object(services, "_write_xray"), \
             patch.object(services, "_atomic"), \
             patch.object(services, "install_expiry_timer"):
            credential = services.xray_add(" Trojan ", " trojan22 ", 30)

        self.assertEqual(credential, "trojan22")
        self.assertEqual(state["accounts"]["trojan22"]["protocol"], "trojan")

    def test_xray_online_ip_counts_fetches_all_accounts_once_with_timeout(self):
        config = {"inbounds": [{"tag": "kennet-api", "port": 10085}]}
        response = {"users": [
            {"email": "alice", "ips": [{"ip": "198.51.100.1"}, {"ip": "198.51.100.2"}]},
            {"email": "bob", "ips": []},
        ]}
        command = SimpleNamespace(returncode=0, stdout=json.dumps(response), stderr="")
        with patch.object(services, "get_xray_config", return_value=config), \
             patch.object(services, "xray_list", return_value=["alice", "bob"]), \
             patch.object(services.subprocess, "run", return_value=command) as run, \
             patch.object(services.time, "monotonic", return_value=1000):
            services._xray_online_ip_cache = None
            counts = services.xray_online_ip_counts("trojan")
            services._xray_online_ip_cache = None

        self.assertEqual(counts, {"alice": 2, "bob": 0})
        self.assertEqual(run.call_count, 1)
        self.assertIn("-all", run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["timeout"], 2)

    def test_xray_online_ip_counts_treats_empty_xray_response_as_zero(self):
        config = {"inbounds": [{"tag": "kennet-api", "port": 10085}]}
        command = SimpleNamespace(returncode=0, stdout="{}\n", stderr="")
        with patch.object(services, "get_xray_config", return_value=config), \
             patch.object(services, "xray_list", return_value=["alice", "bob"]), \
             patch.object(services.subprocess, "run", return_value=command):
            services._xray_online_ip_cache = None
            try:
                counts = services.xray_online_ip_counts("trojan")
            finally:
                services._xray_online_ip_cache = None

        self.assertEqual(counts, {"alice": 0, "bob": 0})

    def test_xray_dashboard_stats_refresh_does_not_block_caller(self):
        import threading
        import time as wall_time

        started = threading.Event()
        release = threading.Event()

        def slow_query(_protocol):
            started.set()
            release.wait(2)
            return {"alice": 1}

        services._invalidate_xray_online_cache()
        try:
            with patch.object(services, "xray_list", return_value=["alice"]), \
                 patch.object(services, "xray_online_ip_counts", side_effect=slow_query):
                before = wall_time.perf_counter()
                services.refresh_xray_online_ip_counts_async()
                elapsed = wall_time.perf_counter() - before
                self.assertLess(elapsed, 0.5)
                self.assertTrue(started.wait(1))
        finally:
            release.set()
            self.assertTrue(services._xray_online_refresh_lock.acquire(timeout=1))
            services._xray_online_refresh_lock.release()

    def test_xray_reset_replaces_configuration_and_removes_only_xray_test_accounts(self):
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config_path = root / "xray" / "config.json"
            config_path.parent.mkdir()
            config_path.write_text(json.dumps({
                "api": {"tag": "legacy"}, "inbounds": [{"tag": "old", "protocol": "vless"}],
                "outbounds": [{"tag": "api", "protocol": "api"}],
            }))
            state_path = root / "services.json"
            state_path.write_text(json.dumps({"domain": "vpn.example.com", "accounts": {
                "alice": {"protocol": "trojan"}, "sshuser": {"protocol": "ssh"}}}))
            expired_path = root / "expired.json"
            expired_path.write_text(json.dumps({"trojan:old": {"username": "old", "protocol": "trojan"},
                                                "ssh:oldssh": {"username": "oldssh", "protocol": "ssh"}}))
            with patch.object(services, "XRAY_CONFIG", config_path), \
                 patch.object(services, "STATE", state_path), \
                 patch.object(services, "EXPIRED_STATE", expired_path), \
                 patch.object(services.shutil, "which", return_value="/usr/bin/xray"), \
                 patch("builtins.input", return_value="RESET XRAY"), \
                 patch.object(services.subprocess, "run", return_value=SimpleNamespace(
                     returncode=0, stdout="active", stderr="")) as run:
                services.xray_reset_from_scratch()

            fresh_config = json.loads(config_path.read_text())
            fresh_state = json.loads(state_path.read_text())
            fresh_expired = json.loads(expired_path.read_text())

        self.assertEqual(fresh_state["accounts"], {"sshuser": {"protocol": "ssh"}})
        self.assertEqual(fresh_expired, {"ssh:oldssh": {"username": "oldssh", "protocol": "ssh"}})
        self.assertEqual([inbound["tag"] for inbound in fresh_config["inbounds"]], ["kennet-api"])
        self.assertTrue(all(item["protocol"] != "api" for item in fresh_config["outbounds"]))
        self.assertEqual(fresh_config["api"]["services"], ["StatsService"])
        self.assertEqual(fresh_config["routing"]["rules"][0]["outboundTag"], fresh_config["api"]["tag"])
        self.assertFalse(any(item.get("tag") == fresh_config["api"]["tag"] for item in fresh_config["outbounds"]))
        self.assertTrue(fresh_config["policy"]["levels"]["0"]["statsUserOnline"])
        self.assertTrue(any(call.args[0] == ["systemctl", "restart", "xray"] for call in run.mock_calls))

    def test_default_outbound_repair_preserves_existing_custom_outbounds(self):
        config = {"outbounds": [{"tag": "proxy", "protocol": "socks"}]}
        self.assertFalse(services._ensure_default_xray_outbound(config))
        self.assertEqual(config["outbounds"], [{"tag": "proxy", "protocol": "socks"}])

    def test_vless_link_matches_working_legacy_ws_profile(self):
        link = services.client_link("vless", "alice", "alice", "vpn.example.com")
        self.assertTrue(link.startswith("vless://alice@vpn.example.com:443?"))
        self.assertIn("security=tls", link)
        self.assertIn("sni=Google.com", link)
        self.assertIn("path=%2Fvless", link)
        self.assertIn("allowInsecure=1", link)

    def test_trojan_link_contains_password_and_tls(self):
        link = services.client_link("trojan", "alice", "alice", "vpn.example.com")
        self.assertTrue(link.startswith("trojan://alice@vpn.example.com:443?"))
        self.assertIn("security=tls", link)
        self.assertIn("type=ws", link)
        self.assertIn("sni=Google.com", link)
        self.assertIn("path=%2Fwhatever%2Ftrojan-ws", link)
        self.assertIn("allowInsecure=1", link)

    def test_vmess_link_is_parseable_client_json(self):
        link = services.client_link("vmess", "alice", "alice", "vpn.example.com")
        data = json.loads(base64.b64decode(link.removeprefix("vmess://")))
        self.assertEqual(data["add"], "vpn.example.com")
        self.assertEqual(data["port"], "443")
        self.assertEqual(data["id"], "alice")
        self.assertEqual(data["tls"], "tls")
        self.assertEqual(data["net"], "ws")
        self.assertEqual(data["path"], "/vmess")
        self.assertEqual(data["sni"], "Google.com")
        self.assertTrue(data["allowInsecure"])

    def test_custom_xray_client_ids_match_account_names(self):
        self.assertEqual(services._xray_client("vless", "alice", "alice")["id"], "alice")
        self.assertEqual(services._xray_client("vmess", "alice", "alice")["id"], "alice")
        self.assertEqual(services._xray_client("trojan", "alice", "alice")["password"], "alice")

    def test_recreating_xray_username_replaces_stale_shared_inbound_credentials(self):
        import gateway_manager

        old = {"password": "stale", "email": "alice"}
        other = {"password": "bob-secret", "email": "bob"}
        config = {"inbounds": [
            {"tag": tag, "settings": {"clients": [dict(old), dict(other), dict(old)]}}
            for tag in services._managed_tags("trojan")
        ]}
        state = {"domain": "vpn.example.com", "accounts": {}}
        with patch.object(services, "state", return_value=state), \
             patch.object(services, "get_xray_config", return_value=config), \
             patch.object(services.Path, "is_file", return_value=True), \
             patch.object(gateway_manager, "is_ready", return_value=(True, "ready")), \
             patch.object(services, "_write_xray"), \
             patch.object(services, "_atomic"), \
             patch.object(services, "install_expiry_timer"):
            services.xray_add("trojan", "alice", 30)

        self.assertEqual(state["accounts"]["alice"]["credential"], "alice")
        for inbound in config["inbounds"]:
            clients = inbound["settings"]["clients"]
            self.assertEqual([client["email"] for client in clients], ["alice", "bob"])
            self.assertEqual(clients[0]["password"], "alice")
            self.assertEqual(clients[1]["password"], "bob-secret")

    def test_upsert_xray_client_replaces_one_identity_without_losing_other_users(self):
        clients = [
            {"id": "old", "email": "alice"},
            {"id": "bob-id", "email": "bob"},
            {"id": "duplicate-old", "email": "alice"},
        ]
        updated = services._upsert_xray_client(clients, {"id": "new", "email": "alice"})
        self.assertEqual(updated, [
            {"id": "new", "email": "alice"},
            {"id": "bob-id", "email": "bob"},
        ])

    def test_trojan_path_change_refreshes_existing_manager_inbound(self):
        config = {"inbounds": [{
            "tag": "kennet-trojan-ws", "protocol": "trojan", "listen": "127.0.0.1",
            "port": 10003, "settings": {"clients": [{"password": "alice", "email": "alice"}]},
            "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/trojan-ws"}},
        }]}
        self.assertTrue(services._refresh_managed_transports(config))
        self.assertEqual(config["inbounds"][0]["streamSettings"]["wsSettings"]["path"], "/whatever/trojan-ws")
        self.assertEqual(config["inbounds"][0]["settings"]["clients"][0]["password"], "alice")

    def test_xray_protocols_share_the_public_tls_port_and_use_distinct_local_backends(self):
        self.assertEqual(set(services.XRAY_PORTS.values()), {443})
        local_ports = [item[0] for layout in services.XRAY_LAYOUT.values() for item in layout]
        self.assertEqual(len(local_ports), len(set(local_ports)))

    def test_xray_shared_inbounds_use_loopback_ws_and_grpc_transports(self):
        clients = [{"id": "id-1", "email": "alice"}]
        inbounds = services._managed_protocol_inbounds("vless", clients)
        self.assertEqual([item["port"] for item in inbounds], [10001, 10005])
        self.assertTrue(all(item["listen"] == "127.0.0.1" for item in inbounds))
        self.assertEqual(inbounds[0]["streamSettings"]["wsSettings"]["path"], "/vless")
        self.assertEqual(inbounds[1]["streamSettings"]["grpcSettings"]["serviceName"], "vless-grpc")
        self.assertEqual(inbounds[0]["streamSettings"]["sockopt"]["trustedXForwardedFor"], ["X-Forwarded-For"])
        self.assertEqual(inbounds[1]["streamSettings"]["sockopt"]["trustedXForwardedFor"], ["X-Forwarded-For"])

    def test_configure_xray_online_stats_migrates_existing_transports_for_client_ips(self):
        from pathlib import Path

        config = {
            "api": {"tag": "kennet-api", "services": ["StatsService"]},
            "stats": {},
            "policy": {"levels": {"0": {"statsUserOnline": True}}},
            "inbounds": [
                {"tag": "kennet-api", "listen": "127.0.0.1", "port": 10086,
                 "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
                {"tag": "kennet-trojan-ws", "listen": "127.0.0.1", "port": 10003,
                 "protocol": "trojan", "settings": {"clients": [{"password": "alice", "email": "alice"}]},
                 "streamSettings": {"network": "ws", "security": "none",
                                    "wsSettings": {"path": "/whatever/trojan-ws"}}},
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["kennet-api"],
                                    "outboundTag": "kennet-api"}]},
        }
        written = {}
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(services, "XRAY_CONFIG", Path(temp) / "config.json"), \
             patch.object(services.shutil, "which", return_value="/usr/bin/xray"), \
             patch.object(services, "_write_xray", side_effect=lambda value: written.update(
                 json.loads(json.dumps(value)))):
            services.XRAY_CONFIG.write_text(json.dumps(config))
            result = services.configure_xray_online_stats()

        self.assertEqual(result, (False, False, True))
        trojan = next(item for item in written["inbounds"] if item["tag"] == "kennet-trojan-ws")
        self.assertEqual(trojan["streamSettings"]["sockopt"]["trustedXForwardedFor"], ["X-Forwarded-For"])

    def test_legacy_trojan_tls_account_migrates_to_shared_inbounds(self):
        config = {"inbounds": [{
            "tag": "kennet-trojan-ADIL", "protocol": "trojan", "port": 443,
            "settings": {"clients": [{"password": "secret", "email": "ADIL"}]},
            "streamSettings": {"network": "tcp", "security": "tls",
                               "tlsSettings": {"certificates": [{"keyFile": "/etc/letsencrypt/live/x/privkey.pem"}]}},
        }, {"tag": "external-inbound", "protocol": "socks", "port": 1080}]}
        migrated = services._migrate_legacy_xray_inbounds(config)
        self.assertEqual(migrated, ["ADIL"])
        self.assertEqual([item["tag"] for item in config["inbounds"]], [
            "external-inbound", "kennet-trojan-ws", "kennet-trojan-grpc"])
        self.assertTrue(all(item["listen"] == "127.0.0.1" for item in config["inbounds"][1:]))
        self.assertTrue(all(item["settings"]["clients"][0]["password"] == "secret"
                            for item in config["inbounds"][1:]))

    @patch.object(services, "_run")
    @patch.object(services, "open_ports")
    @patch.object(services.subprocess, "run")
    @patch.object(services.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("203.0.113.8", 0))])
    def test_tls_certificate_uses_email_free_registration(self, _dns, run, allow, command):
        run.return_value = SimpleNamespace(stdout="", returncode=1)
        with patch.object(services.shutil, "which", return_value=None):
            services.acquire_tls_certificate("vpn.example.com")
        certbot = [call.args[0] for call in command.mock_calls]
        self.assertTrue(any("--register-unsafely-without-email" in args for args in certbot))

    def test_created_xray_account_prints_protocol_specific_details_and_link(self):
        output = StringIO()
        with patch.object(services, "state", return_value={"domain": "vpn.example.com"}), \
             patch("builtins.input", return_value="0"), redirect_stdout(output):
            services.show_created_account("vless", "alice", "uuid-123", 30)
        text = output.getvalue()
        self.assertIn("VLESS ACCOUNT", text)
        self.assertIn("Port TLS", text)
        self.assertIn("443/TCP", text)
        self.assertIn("vless://uuid-123@vpn.example.com:443", text)


if __name__ == "__main__":
    unittest.main()
