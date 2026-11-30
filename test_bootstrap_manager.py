"""Release gates for first-boot provisioning."""

from __future__ import annotations

import os
import io
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack, redirect_stdout

import bootstrap_manager


class BootstrapManagerTests(unittest.TestCase):
    def test_install_script_allows_tee_redirected_stdout_with_interactive_tty(self):
        script = Path(__file__).with_name("install.sh").read_text(encoding="utf-8")

        self.assertNotIn('[[ ! -t 1 || ! -r /dev/tty ]]', script)
        self.assertGreaterEqual(script.count('if [[ ! -r /dev/tty ]]; then'), 2)

    def test_install_script_reads_reboot_confirmation_directly_from_tty(self):
        script = Path(__file__).with_name("install.sh").read_text(encoding="utf-8")

        self.assertIn('KENNET_REBOOT_PROMPT_EXTERNAL=1 python3 -u', script)
        self.assertIn('read -r -p "Setup completed successfully. Reboot now? [y/N]: " reboot_answer </dev/tty', script)
        self.assertIn('y|yes)', script)

    def test_host_startup_ignores_disabled_networkd_units(self):
        responses = {
            ("is-enabled", "systemd-networkd.service"): (1, "disabled\n"),
        }

        def run(command, **_kwargs):
            key = tuple(command[1:])
            code, output = responses[key]
            return SimpleNamespace(returncode=code, stdout=output)

        with patch.object(bootstrap_manager.subprocess, "run", side_effect=run):
            ok, detail = bootstrap_manager._verify_host_startup_units()

        self.assertTrue(ok)
        self.assertIn("Enabled network", detail)

    def test_host_startup_fails_when_enabled_networkd_is_inactive(self):
        responses = {
            ("is-enabled", "systemd-networkd.service"): (0, "enabled\n"),
            ("is-active", "--quiet", "systemd-networkd.service"): (3, ""),
        }

        def run(command, **_kwargs):
            key = tuple(command[1:])
            code, output = responses[key]
            return SimpleNamespace(returncode=code, stdout=output)

        with patch.object(bootstrap_manager.subprocess, "run", side_effect=run):
            ok, detail = bootstrap_manager._verify_host_startup_units()

        self.assertFalse(ok)
        self.assertIn("systemd-networkd.service", detail)

    def test_completed_oneshot_wait_online_does_not_block_reboot_prompt(self):
        calls = []

        def run(command, **_kwargs):
            calls.append(command)
            if command[1:3] == ["is-enabled", "systemd-networkd.service"]:
                return SimpleNamespace(returncode=0, stdout="enabled\n")
            return SimpleNamespace(returncode=0, stdout="")

        with patch.object(bootstrap_manager.subprocess, "run", side_effect=run):
            ok, detail = bootstrap_manager._verify_host_startup_units()

        self.assertTrue(ok)
        self.assertIn("transient boot check", detail)
        self.assertFalse(any("systemd-networkd-wait-online.service" in call for call in calls))

    def test_primary_domain_prompt_uses_blue_card_and_clear_dns_guidance(self):
        output = io.StringIO()
        prompt_values: list[str] = []

        with redirect_stdout(output):
            domain = bootstrap_manager._prompt_primary_domain(
                lambda prompt: (prompt_values.append(prompt) or "vpn.example.net"),
                "",
            )

        self.assertEqual(domain, "vpn.example.net")
        self.assertIn("PRIMARY DOMAIN & TLS", output.getvalue())
        self.assertIn("DNS-only A record must point to this VPS IPv4", output.getvalue())
        self.assertIn("\033[94m", output.getvalue())
        self.assertIn("\033[94m", prompt_values[0])
        self.assertIn("PRIMARY DOMAIN", prompt_values[0])

    def test_complete_setup_is_limited_to_supported_ubuntu_architecture(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / "os-release"
            release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n', encoding="utf-8")
            self.assertEqual(bootstrap_manager.supported_host(release, "x86_64"),
                             (True, "Ubuntu 24.04 LTS / x86_64"))
            allowed, reason = bootstrap_manager.supported_host(release, "aarch64")
            self.assertFalse(allowed)
            self.assertIn("UDP Custom", reason)

    def test_non_ubuntu_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / "os-release"
            release.write_text('ID=debian\nVERSION_ID="12"\n', encoding="utf-8")
            allowed, reason = bootstrap_manager.supported_host(release, "x86_64")
            self.assertFalse(allowed)
            self.assertIn("Ubuntu 24.04", reason)

    def test_provision_attempts_independent_services_after_tls_failure(self):
        import services_manager

        calls: list[str] = []
        def fail_domain(_domain):
            calls.append("domain")
            raise RuntimeError("DNS is not ready")

        with patch.object(bootstrap_manager.os, "geteuid", return_value=0, create=True), \
             patch.object(bootstrap_manager.os, "isatty", return_value=True), \
             patch.object(bootstrap_manager, "supported_host", return_value=(True, "test host")), \
             patch.object(bootstrap_manager, "_verify_step", return_value=True), \
             patch.object(bootstrap_manager, "_verify_host_startup_units", return_value=(True, "ready")), \
             patch("host_readiness.prepare_host_readiness", return_value=[]), \
             patch.object(bootstrap_manager, "_public_ipv4", return_value=None), \
             patch.object(bootstrap_manager.subprocess, "run",
                          return_value=SimpleNamespace(stdout="192.0.2.2 STREAM\n")), \
             patch.object(services_manager, "install_ssh", side_effect=lambda: calls.append("ssh")), \
             patch.object(services_manager, "install_ssh_ip_limit", side_effect=lambda: calls.append("ssh-ip")), \
             patch.object(services_manager, "install_expiry_timer", side_effect=lambda: calls.append("expiry")), \
             patch.object(services_manager, "xray_install", side_effect=lambda: calls.append("xray")), \
             patch.object(services_manager, "set_domain", side_effect=fail_domain), \
             patch.object(bootstrap_manager, "_install_dropbear", side_effect=lambda: calls.append("dropbear")), \
             patch.object(bootstrap_manager, "_install_openvpn", side_effect=lambda: calls.append("openvpn")) as openvpn, \
             patch.object(bootstrap_manager, "_install_udp_custom", side_effect=lambda: calls.append("udp")), \
             patch.object(bootstrap_manager, "_install_wireguard", side_effect=lambda: calls.append("wireguard")), \
             patch.object(bootstrap_manager, "_install_dnstt", side_effect=lambda domain: calls.append(f"dnstt:{domain}")), \
             patch("builtins.print"):
            complete = bootstrap_manager.provision_all(ask=lambda _prompt: "vpn.example.net")

        self.assertFalse(complete)
        self.assertEqual(calls, ["domain", "ssh", "ssh-ip", "expiry", "xray", "dropbear",
                                 "udp", "wireguard", "dnstt:vpn.example.net"])
        openvpn.assert_not_called()

    def test_primary_domain_preflight_rejects_wrong_dns_target(self):
        import services_manager
        with patch.object(bootstrap_manager.subprocess, "run",
                          return_value=SimpleNamespace(stdout="198.51.100.40 STREAM\n")), \
             patch.object(services_manager, "set_domain") as set_domain:
            with self.assertRaisesRegex(RuntimeError, "this VPS is 203.0.113.9"):
                bootstrap_manager._set_domain_after_dns_check("vpn.example.net", "203.0.113.9", services_manager)
        set_domain.assert_not_called()

    def test_dnstt_domain_settings_are_derived_from_the_user_domain(self):
        import json
        import dnstt_manager
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(dnstt_manager, "CONFIG", Path(directory) / "dnstt-manager.json"):
            values = dnstt_manager.configure_for_primary_domain("Vpn.Example.Net.")
            saved = json.loads(dnstt_manager.CONFIG.read_text(encoding="utf-8"))

        self.assertEqual(values, saved)
        self.assertEqual(saved["base_domain"], "dnstt.vpn.example.net")
        self.assertEqual(saved["nameserver_host"], "ns1.vpn.example.net")
        self.assertEqual(saved["doh_url"], "https://cloudflare-dns.com/dns-query")

    def test_first_boot_completes_with_only_the_primary_domain_prompt(self):
        import services_manager
        calls: list[str] = []

        def auto_step(name):
            def run(*_args, **_kwargs):
                self.assertTrue(services_manager.automatic_provisioning())
                self.assertTrue(services_manager.confirm_action("must not prompt"))
                calls.append(name)
            return run

        ask_calls: list[str] = []
        def ask(prompt):
            ask_calls.append(prompt)
            return "vpn.example.net" if len(ask_calls) == 1 else "n"

        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {}, clear=True))
            stack.enter_context(patch.object(bootstrap_manager.os, "geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(bootstrap_manager.os, "isatty", return_value=True))
            stack.enter_context(patch.object(bootstrap_manager, "supported_host", return_value=(True, "test host")))
            stack.enter_context(patch.object(bootstrap_manager, "_public_ipv4", return_value=None))
            stack.enter_context(patch.object(bootstrap_manager, "_verify_host_startup_units", return_value=(True, "ready")))
            stack.enter_context(patch("host_readiness.prepare_host_readiness", return_value=[]))
            stack.enter_context(patch.object(bootstrap_manager.subprocess, "run",
                                             return_value=SimpleNamespace(stdout="192.0.2.2 STREAM\n")))
            stack.enter_context(patch.object(bootstrap_manager, "_verify_step", return_value=True))
            stack.enter_context(patch.object(services_manager, "set_domain", side_effect=auto_step("domain")))
            stack.enter_context(patch.object(services_manager, "install_ssh", side_effect=auto_step("ssh")))
            stack.enter_context(patch.object(services_manager, "install_ssh_ip_limit", side_effect=auto_step("ssh-ip")))
            stack.enter_context(patch.object(services_manager, "install_expiry_timer", side_effect=auto_step("expiry")))
            stack.enter_context(patch.object(services_manager, "xray_install", side_effect=auto_step("xray")))
            stack.enter_context(patch.object(bootstrap_manager, "_install_dropbear", side_effect=auto_step("dropbear")))
            stack.enter_context(patch.object(bootstrap_manager, "_install_openvpn", side_effect=auto_step("openvpn")))
            stack.enter_context(patch.object(bootstrap_manager, "_install_udp_custom", side_effect=auto_step("udp")))
            stack.enter_context(patch.object(bootstrap_manager, "_install_wireguard", side_effect=auto_step("wireguard")))
            stack.enter_context(patch.object(bootstrap_manager, "_install_dnstt", side_effect=lambda domain: (auto_step("dnstt")(), self.assertEqual(domain, "vpn.example.net"))))
            stack.enter_context(patch("builtins.input", side_effect=AssertionError("per-service prompt was not expected")))
            stack.enter_context(patch("builtins.print"))
            self.assertTrue(bootstrap_manager.provision_all(ask=ask))

        self.assertEqual(len(ask_calls), 2)
        self.assertIn("PRIMARY DOMAIN", ask_calls[0])
        self.assertIn("Reboot now?", ask_calls[1])
        self.assertEqual(calls, ["domain", "ssh", "ssh-ip", "expiry", "xray", "dropbear",
                                 "openvpn", "udp", "wireguard", "dnstt"])
        self.assertNotIn("KENNET_AUTO_PROVISION", os.environ)

    def test_reboot_is_requested_only_after_explicit_yes(self):
        with patch.object(bootstrap_manager.subprocess, "run") as run, \
             patch("builtins.print"):
            bootstrap_manager._offer_reboot(lambda _prompt: "yes")

        run.assert_called_once_with(["systemctl", "reboot"], check=True, timeout=10)

    def test_reboot_confirmation_accepts_bracketed_terminal_paste(self):
        with patch.object(bootstrap_manager.subprocess, "run") as run, \
             patch("builtins.print"):
            bootstrap_manager._offer_reboot(lambda _prompt: "\x1b[200~y\x1b[201~")

        run.assert_called_once_with(["systemctl", "reboot"], check=True, timeout=10)

    def test_reboot_prompt_defaults_to_not_rebooting(self):
        with patch.object(bootstrap_manager.subprocess, "run") as run, \
             patch("builtins.print"):
            bootstrap_manager._offer_reboot(lambda _prompt: "")

        run.assert_not_called()

    def test_auto_provision_confirmation_does_not_prompt(self):
        import services_manager
        with patch.dict("os.environ", {"KENNET_AUTO_PROVISION": "1"}), \
             patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            self.assertTrue(services_manager.confirm_action("Type YES"))


if __name__ == "__main__":
    unittest.main()
