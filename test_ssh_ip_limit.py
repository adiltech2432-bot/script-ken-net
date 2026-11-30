import multiprocessing
import tempfile
import unittest
from pathlib import Path

import ssh_ip_limit


def _no_active_ips(_username):
    return set()


def _claim_ip(username, remote_ip, state_path, pending_path, lock_path, barrier, results):
    barrier.wait(timeout=10)
    results.put(ssh_ip_limit.allowed(
        username,
        remote_ip,
        state_path=state_path,
        pending_path=pending_path,
        lock_path=lock_path,
        active_ip_lookup=_no_active_ips,
    ))


class SshIpLimitTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.state = self.root / "services.json"
        self.pending = self.root / "pending.json"
        self.lock = self.root / "limit.lock"
        self.state.write_text(
            '{"accounts":{"alice":{"protocol":"ssh","max_ips":1}}}',
            encoding="utf-8",
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def check(self, remote_ip, *, active_ips=_no_active_ips, now=1_000):
        return ssh_ip_limit.allowed(
            "alice",
            remote_ip,
            state_path=self.state,
            pending_path=self.pending,
            lock_path=self.lock,
            active_ip_lookup=active_ips,
            now=now,
        )

    def test_limit_one_allows_first_ip_and_reconnects_from_same_ip(self):
        self.assertTrue(self.check("198.51.100.10"))
        self.assertTrue(self.check("198.51.100.10"))
        self.assertFalse(self.check("198.51.100.11"))

    def test_existing_non_tty_ssh_ip_counts_against_limit(self):
        active = lambda _username: {"198.51.100.10"}
        self.assertTrue(self.check("198.51.100.10", active_ips=active))
        self.assertFalse(self.check("198.51.100.11", active_ips=active))

    def test_expired_reservation_is_reclaimed(self):
        self.pending.write_text(
            '{"alice":{"198.51.100.10":1}}', encoding="utf-8"
        )
        self.assertTrue(self.check("198.51.100.11", now=1_000))
        stored = __import__("json").loads(self.pending.read_text(encoding="utf-8"))
        self.assertEqual(set(stored["alice"]), {"198.51.100.11"})

    def test_unlimited_or_non_ssh_accounts_bypass_ip_reservations(self):
        self.state.write_text(
            '{"accounts":{"alice":{"protocol":"ssh","max_ips":0},'
            '"bob":{"protocol":"vless","max_ips":1}}}',
            encoding="utf-8",
        )
        self.assertTrue(self.check("not-an-ip"))
        self.assertTrue(ssh_ip_limit.allowed(
            "bob", "not-an-ip", state_path=self.state, pending_path=self.pending,
            lock_path=self.lock, active_ip_lookup=_no_active_ips,
        ))

    def test_ss_parser_maps_authenticated_sshd_process_to_source_ip(self):
        output = (
            '0 0 57.131.20.244:22 198.51.100.10:50123 '
            'users:(("sshd",pid=100,fd=4),("sshd",pid=101,fd=4))\n'
            '0 0 [2001:db8::1]:22 [2001:db8::5]:50124 '
            'users:(("sshd",pid=200,fd=4),("sshd",pid=201,fd=4))\n'
        )
        owners = {100: None, 101: "alice", 200: None, 201: "alice"}
        result = ssh_ip_limit._active_ips_from_ss(
            output, "alice", lambda pid: owners.get(pid)
        )
        self.assertEqual(result, {"198.51.100.10", "2001:db8::5"})

    def test_simultaneous_new_ips_cannot_both_claim_the_last_slot(self):
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(2)
        results = context.Queue()
        processes = [
            context.Process(
                target=_claim_ip,
                args=("alice", remote_ip, str(self.state), str(self.pending),
                      str(self.lock), barrier, results),
            )
            for remote_ip in ("198.51.100.10", "198.51.100.11")
        ]
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=15) for _ in processes]
        for process in processes:
            process.join(timeout=15)
        self.assertTrue(all(process.exitcode == 0 for process in processes))
        self.assertCountEqual(outcomes, [True, False])


if __name__ == "__main__":
    unittest.main()
