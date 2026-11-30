import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dnstt_manager
import dnstt_mux
import services_manager
import udp_custom_manager
import wireguard_manager


def dns_query(name):
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"


class WireGuardTests(unittest.TestCase):
    def test_server_setup_completes_with_automatic_provisioning(self):
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def mapped_path(value):
                if str(value) == "/etc/wireguard":
                    return root
                if str(value) == "/etc/sysctl.d/99-kennet-wireguard.conf":
                    return root / "wireguard-sysctl.conf"
                return Path(value)

            def run(args, **_kwargs):
                commands.append(args)
                if args[:4] == ["ip", "-o", "route", "get"]:
                    return "1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.10"
                if args == ["wg", "genkey"]:
                    return "private-key"
                if args == ["wg", "pubkey"]:
                    return "public-key"
                return ""

            with patch.object(wireguard_manager.os, "geteuid", return_value=0, create=True), \
                 patch.object(wireguard_manager, "Path", side_effect=mapped_path), \
                 patch.object(wireguard_manager, "_run", side_effect=run), \
                 patch.object(wireguard_manager, "_atomic_text"), \
                 patch.object(services_manager, "automatic_provisioning", return_value=True), \
                 patch.object(services_manager, "confirm_action", return_value=True), \
                 patch.object(services_manager, "open_ports") as open_ports:
                wireguard_manager.setup_server()

        self.assertIn(["systemctl", "enable", "--now", "wg-quick@wg0.service"], commands)
        open_ports.assert_called_once_with([("udp", 51820)])

    def test_allocates_unused_address_from_interface_subnet(self):
        address = wireguard_manager.allocate_client_ip("10.44.0.1/24", ["10.44.0.2/32", "10.44.0.3/32"])
        self.assertEqual(address, "10.44.0.4/32")

    def test_adds_and_removes_peer_without_touching_other_peer(self):
        original = "[Interface]\nAddress = 10.44.0.1/24\n\n[Peer]\nPublicKey = KEEP\nAllowedIPs = 10.44.0.2/32\n"
        with_peer = wireguard_manager.replace_or_append_peer(original, "NEW", "10.44.0.3/32")
        self.assertIn("PublicKey = KEEP", with_peer)
        self.assertIn("PublicKey = NEW", with_peer)
        removed = wireguard_manager.replace_or_append_peer(with_peer, "NEW", None)
        self.assertIn("PublicKey = KEEP", removed)
        self.assertNotIn("PublicKey = NEW", removed)

    def test_client_profile_rejects_line_break_injection(self):
        with self.assertRaises(ValueError):
            wireguard_manager.client_profile("priv", "10.44.0.2/32", "1.1.1.1\nPostUp=bad", "pub",
                                             "vpn.example.com:51820", "0.0.0.0/0")

    def test_server_setup_config_contains_nat_and_forwarding_rules(self):
        text = wireguard_manager.render_server_config("wg0", "10.44.0.1/24", 51820, "private", "eth0")
        self.assertIn("ListenPort = 51820", text)
        self.assertIn("iptables -t nat -A POSTROUTING", text)
        self.assertIn("iptables -t nat -D POSTROUTING", text)

    def test_server_setup_rejects_shell_metacharacters_in_interface(self):
        with self.assertRaises(ValueError):
            wireguard_manager.render_server_config("wg0;touch", "10.44.0.1/24", 51820, "private", "eth0")

    def test_peer_renewal_updates_expiry_and_clears_trial_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "peers.json").write_text(json.dumps({"alice": {"trial": True}}))
            with patch.object(wireguard_manager, "ROOT", root):
                wireguard_manager.renew_peer("alice", 14)
                saved = wireguard_manager.list_peers()["alice"]
        self.assertFalse(saved["trial"])
        self.assertTrue(saved["expires_at"])


class DnsttTests(unittest.TestCase):
    def test_routes_dns_question_to_most_specific_domain(self):
        packet = dns_query("abc.alice.tunnel.example.com")
        question = dnstt_mux.dns_question_name(packet)
        port = dnstt_mux.choose_backend(question, {
            "tunnel.example.com": 5401,
            "alice.tunnel.example.com": 5402,
        })
        self.assertEqual(question, "abc.alice.tunnel.example.com")
        self.assertEqual(port, 5402)

    def test_drops_unmatched_domains(self):
        self.assertIsNone(dnstt_mux.choose_backend("abc.other.example.com", {"tunnel.example.com": 5401}))

    def test_rejects_truncated_or_non_query_packets(self):
        with self.assertRaises(ValueError):
            dnstt_mux.dns_question_name(b"\x00" * 12)

    def test_accounts_use_dns_safe_names(self):
        self.assertIsNone(dnstt_manager.NAME_RE.fullmatch("client_one"))
        self.assertIsNotNone(dnstt_manager.NAME_RE.fullmatch("client-one"))

    def test_endpoint_renewal_updates_expiry_and_clears_trial_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            accounts = Path(directory) / "accounts.json"
            accounts.write_text(json.dumps({"alice": {"trial": True}}))
            with patch.object(dnstt_manager, "ACCOUNTS", accounts):
                dnstt_manager.renew_account("alice", 14)
                saved = dnstt_manager.account_details("alice")
        self.assertFalse(saved["trial"])
        self.assertTrue(saved["expires_at"])


class UdpCustomInstallTests(unittest.TestCase):
    def _install_with_download(self, *, download_status=0, existing=b"old-binary"):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        binary = root / "udp-custom"
        binary.write_bytes(existing)
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            if args[0] == "curl":
                if download_status == 0:
                    Path(args[-1]).write_bytes(b"new-binary")
                return type("Result", (), {
                    "returncode": download_status,
                    "stderr": "download failed" if download_status else "",
                })()
            return type("Result", (), {"returncode": 0, "stderr": ""})()

        return temporary, root, binary, calls, fake_run

    def test_install_atomically_replaces_live_binary_and_restarts_service(self):
        temporary, root, binary, calls, fake_run = self._install_with_download()
        run_actions = []

        with temporary, \
             patch.object(udp_custom_manager, "ROOT", root), \
             patch.object(udp_custom_manager, "BIN", binary), \
             patch.object(udp_custom_manager, "CONFIG", root / "config.json"), \
             patch.object(udp_custom_manager, "UNIT", root / "kennet-udp-custom.service"), \
             patch.object(udp_custom_manager, "STATE", root / "udp-custom.json"), \
             patch.object(udp_custom_manager.os, "geteuid", return_value=0, create=True), \
             patch.object(udp_custom_manager.platform, "machine", return_value="x86_64"), \
             patch.object(udp_custom_manager.shutil, "which", return_value="/usr/bin/curl"), \
             patch.object(udp_custom_manager.services_manager, "confirm_action", return_value=True), \
             patch.object(udp_custom_manager.subprocess, "run", side_effect=fake_run), \
             patch.object(udp_custom_manager, "exclusions", return_value=[53, 2200, 51820]), \
             patch.object(udp_custom_manager, "_run", side_effect=lambda args: run_actions.append(args) or ""), \
             patch("builtins.print"):
            udp_custom_manager.install()
            self.assertEqual(binary.read_bytes(), b"new-binary")
            curl_call = next(call for call in calls if call[0] == "curl")
            self.assertNotEqual(curl_call[-1], str(binary))
            self.assertIn(["systemctl", "restart", "kennet-udp-custom.service"], run_actions)
            self.assertEqual([path.name for path in root.iterdir() if path.name.startswith(".udp-custom.")], [])

    def test_failed_download_preserves_existing_binary(self):
        temporary, root, binary, _calls, fake_run = self._install_with_download(download_status=22)

        with temporary:
            with patch.object(udp_custom_manager, "ROOT", root), \
                 patch.object(udp_custom_manager, "BIN", binary), \
                 patch.object(udp_custom_manager.os, "geteuid", return_value=0, create=True), \
                 patch.object(udp_custom_manager.platform, "machine", return_value="x86_64"), \
                 patch.object(udp_custom_manager.shutil, "which", return_value="/usr/bin/curl"), \
                 patch.object(udp_custom_manager.services_manager, "confirm_action", return_value=True), \
                 patch.object(udp_custom_manager.subprocess, "run", side_effect=fake_run):
                with self.assertRaisesRegex(RuntimeError, "download failed"):
                    udp_custom_manager.install()
            self.assertEqual(binary.read_bytes(), b"old-binary")
            self.assertEqual([path.name for path in root.iterdir()], [binary.name])


class _EchoDns(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


class _Capture(asyncio.DatagramProtocol):
    def __init__(self):
        self.response = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, _addr):
        if not self.response.done():
            self.response.set_result(data)


class DnsttRouterIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_router_forwards_and_returns_datagrams(self):
        loop = asyncio.get_running_loop()
        backend, _ = await loop.create_datagram_endpoint(
            _EchoDns, local_addr=("127.0.0.1", 0)
        )
        backend_port = backend.get_extra_info("sockname")[1]
        router, _ = await loop.create_datagram_endpoint(
            lambda: dnstt_mux.DnsRouter({"tunnel.example.com": backend_port}),
            local_addr=("127.0.0.1", 0),
        )
        capture = _Capture()
        client, _ = await loop.create_datagram_endpoint(
            lambda: capture, local_addr=("127.0.0.1", 0)
        )
        try:
            packet = dns_query("x.tunnel.example.com")
            client.sendto(packet, router.get_extra_info("sockname"))
            response = await asyncio.wait_for(capture.response, timeout=2)
            self.assertEqual(response, packet)
        finally:
            client.close()
            router.close()
            backend.close()


if __name__ == "__main__":
    unittest.main()
