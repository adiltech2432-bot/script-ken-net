"""Regression tests for narrowly scoped fresh-host startup repairs."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import yaml

import host_readiness


class HostReadinessTests(unittest.TestCase):
    def test_known_cloud_init_bootcmd_is_skipped_only_after_ssh_config_is_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cloud_cfg = root / "cloud.cfg"
            user_data = root / "user-data.txt"
            status_file = root / "status.json"
            cloud_cfg.write_text(
                "cloud_init_modules:\n  - seed_random\n  - bootcmd\n  - write_files\n"
                "cloud_config_modules:\n  - runcmd\n", encoding="utf-8")
            user_data.write_text(yaml.safe_dump({"bootcmd": host_readiness.KNOWN_CONTABO_BOOTCMD}),
                                 encoding="utf-8")
            status_file.write_text(json.dumps({"v1": {"init": {
                "errors": ["('bootcmd', ProcessExecutionError)"],
                "recoverable_errors": {"WARNING": ["Failed bootcmd"],
                                        "DEPRECATED": ["old chpasswd format"]},
            }}}), encoding="utf-8")
            calls = []

            def runner(command, **_kwargs):
                calls.append(command)
                if command == ["sshd", "-T"]:
                    return SimpleNamespace(returncode=0, stdout="permitrootlogin yes\n")
                return SimpleNamespace(returncode=0, stdout="")

            message = host_readiness.repair_known_cloud_init_bootcmd(
                cloud_cfg=cloud_cfg, user_data=user_data, status_file=status_file, runner=runner)

            self.assertIn("unit is active", message)
            self.assertNotIn("  - bootcmd\n", cloud_cfg.read_text(encoding="utf-8"))
            state = json.loads(status_file.read_text(encoding="utf-8"))["v1"]["init"]
            self.assertEqual(state["errors"], [])
            self.assertNotIn("WARNING", state["recoverable_errors"])
            self.assertEqual(state["recoverable_errors"]["DEPRECATED"], ["old chpasswd format"])
            self.assertIn(["systemctl", "reload", "ssh.service"], calls)
            self.assertTrue(cloud_cfg.with_name("cloud.cfg.kennet-backup").exists())
            self.assertTrue(status_file.with_name("status.json.kennet-backup").exists())

    def test_unknown_cloud_init_bootcmd_is_never_modified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cloud_cfg = root / "cloud.cfg"
            user_data = root / "user-data.txt"
            status_file = root / "status.json"
            cloud_cfg.write_text("cloud_init_modules:\n  - bootcmd\n", encoding="utf-8")
            user_data.write_text("#cloud-config\nbootcmd:\n  - echo custom\n", encoding="utf-8")
            status_file.write_text(json.dumps({"v1": {"init": {
                "errors": ["('bootcmd', ProcessExecutionError)"]}}}), encoding="utf-8")
            original_cfg = cloud_cfg.read_bytes()
            original_status = status_file.read_bytes()

            message = host_readiness.repair_known_cloud_init_bootcmd(
                cloud_cfg=cloud_cfg, user_data=user_data, status_file=status_file)

            self.assertIn("no matching provider bootcmd", message)
            self.assertEqual(cloud_cfg.read_bytes(), original_cfg)
            self.assertEqual(status_file.read_bytes(), original_status)

    def test_static_ipv6_network_wait_is_repaired_transactionally(self):
        with tempfile.TemporaryDirectory() as directory:
            fragment = Path(directory) / "99-kennet-network-readiness.yaml"
            network_state = """● 2: eth0
                   State: routable (configuring)
                Online state: online
"""
            netplan = """network:
  version: 2
  ethernets:
    eth0:
      addresses: [2a02:c207:2379:9070::1/64]
      routes:
        - to: default
          via: fe80::1
      nameservers:
        addresses: [195.179.224.53]
"""
            calls = []

            def runner(command, **_kwargs):
                calls.append(command)
                if command[:2] == ["networkctl", "status"]:
                    return SimpleNamespace(returncode=0, stdout=network_state)
                if command == ["netplan", "get"]:
                    return SimpleNamespace(returncode=0, stdout=netplan)
                return SimpleNamespace(returncode=0, stdout="")

            message = host_readiness.repair_static_ipv6_wait_online(
                netplan_fragment=fragment, runner=runner)

            self.assertIn("static interface eth0", message)
            self.assertFalse(yaml.safe_load(fragment.read_text(encoding="utf-8"))[
                "network"]["ethernets"]["eth0"]["accept-ra"])
            self.assertIn(["netplan", "generate"], calls)
            self.assertIn(["netplan", "apply"], calls)
            self.assertIn(["systemctl", "start", "systemd-networkd-wait-online.service"], calls)

    def test_static_ipv6_repair_does_not_change_a_dnsless_interface(self):
        with tempfile.TemporaryDirectory() as directory:
            fragment = Path(directory) / "99-kennet-network-readiness.yaml"
            calls = []

            def runner(command, **_kwargs):
                calls.append(command)
                if command[:2] == ["networkctl", "status"]:
                    return SimpleNamespace(returncode=0, stdout="● 2: eth0\nState: routable (configuring)\n")
                return SimpleNamespace(returncode=0, stdout=(
                    "network:\n  version: 2\n  ethernets:\n    eth0:\n"
                    "      addresses: [2a02:c207::1/64]\n"
                    "      routes: [{to: default, via: fe80::1}]\n"))

            message = host_readiness.repair_static_ipv6_wait_online(
                netplan_fragment=fragment, runner=runner)

            self.assertIn("no fully static IPv6 interface", message)
            self.assertFalse(fragment.exists())
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
