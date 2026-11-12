import importlib.util
import multiprocessing
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "github_browser_gate.py"
spec = importlib.util.spec_from_file_location("github_browser_gate", SCRIPT)
gate_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate_module)


def try_acquire(directory, results):
    gate = gate_module.Gate(directory, lambda: 5000)
    results.put(gate.acquire_once("worker", "search", "abcd", "dashed")["status"])


class GitHubBrowserGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1000
        self.gate = gate_module.Gate(self.temp.name, lambda: self.now)

    def test_initial_cooldown_spacing_and_serial_lease(self):
        self.assertEqual(self.gate.acquire_once("one", "search", "abcd", "dashed")["reason"], "cooldown")
        self.now += gate_module.INITIAL_COOLDOWN
        lease = self.gate.acquire_once("one", "search", "abcd", "dashed")
        self.assertEqual(lease["status"], "acquired")
        self.assertEqual(self.gate.acquire_once("two", "page")["reason"], "active lease")
        self.gate.release(lease["token"], "ok")
        self.assertEqual(self.gate.acquire_once("two", "page")["reason"], "action spacing")
        self.now += 15
        page = self.gate.acquire_once("two", "page")
        self.gate.release(page["token"], "ok")
        self.now += 15
        self.assertEqual(self.gate.acquire_once("one", "search", "abcd", "undashed")["reason"], "search spacing")
        self.now += 30
        self.assertEqual(self.gate.acquire_once("one", "search", "abcd", "undashed")["status"], "acquired")

    def test_rolling_budget_counts_values_and_forms(self):
        self.gate.status()
        self.now += gate_module.INITIAL_COOLDOWN
        for i in range(5):
            lease = self.gate.acquire_once("worker", "search", "abcd", f"form{i}")
            self.assertEqual(lease["status"], "acquired")
            self.gate.release(lease["token"], "ok")
            self.now += 60
        blocked = self.gate.acquire_once("worker", "search", "ef01", "dashed")
        self.assertEqual(blocked["reason"], "search budget")
        self.assertEqual(self.gate.status()["searches_last_600s"], 5)
        self.assertEqual(self.gate.status()["distinct_uuids_last_600s"], 1)
        self.now = blocked["retry_at"] + 0.01
        self.assertEqual(self.gate.acquire_once("worker", "search", "ef01", "dashed")["status"], "acquired")

    def test_rate_limit_and_expired_lease_fail_closed(self):
        self.gate.status()
        self.now += gate_module.INITIAL_COOLDOWN
        lease = self.gate.acquire_once("worker", "page")
        result = self.gate.release(lease["token"], "limited", 4000)
        self.assertEqual(result["cooldown_until"], self.now + 4000)
        self.now += 4000
        lease = self.gate.acquire_once("worker", "page")
        result = self.gate.release(lease["token"], "limited")
        self.assertEqual(result["cooldown_until"], self.now + 3600)
        self.now += 3600
        self.gate.acquire_once("worker", "page")
        self.now += gate_module.LEASE_SECONDS
        result = self.gate.acquire_once("other", "page")
        self.assertEqual(result["reason"], "cooldown")
        self.assertGreaterEqual(result["wait_seconds"], gate_module.INITIAL_COOLDOWN)

    def test_multiple_processes_cannot_acquire_simultaneously(self):
        self.gate.status()
        ctx = multiprocessing.get_context("fork")
        results = ctx.Queue()
        workers = [ctx.Process(target=try_acquire, args=(self.temp.name, results)) for _ in range(8)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(10)
            self.assertEqual(worker.exitcode, 0)
        statuses = [results.get(timeout=2) for _ in workers]
        self.assertEqual(statuses.count("acquired"), 1)
        self.assertEqual(statuses.count("wait"), 7)

    def test_expired_release_persists_cooldown(self):
        self.gate.status()
        self.now += gate_module.INITIAL_COOLDOWN
        lease = self.gate.acquire_once("worker", "page")
        self.now += gate_module.LEASE_SECONDS
        self.assertEqual(self.gate.release(lease["token"], "ok")["status"], "error")
        self.assertEqual(self.gate.status()["cooldown_until"], self.now + gate_module.INITIAL_COOLDOWN)
        self.assertEqual(self.gate.acquire_once("other", "page")["reason"], "cooldown")

    def test_emergency_block_is_shared_and_never_shortens_cooldown(self):
        self.gate.status()
        self.now += gate_module.INITIAL_COOLDOWN
        first = self.gate.acquire_once("first", "page")
        blocked = self.gate.block("second", 7200)
        self.assertEqual(blocked["cooldown_until"], self.now + 7200)
        self.gate.release(first["token"], "ok")
        self.assertEqual(self.gate.acquire_once("third", "search", "abcd", "dashed")["reason"], "cooldown")
        self.assertEqual(self.gate.status()["cooldown_until"], self.now + 7200)

    def test_hourly_budget_and_uuid_aliases(self):
        self.assertEqual(
            gate_module.canonical_uuid("ABCD"),
            gate_module.canonical_uuid("0000abcd-0000-1000-8000-00805f9b34fb"),
        )
        self.gate.status()
        self.now += gate_module.INITIAL_COOLDOWN
        for i in range(24):
            lease = self.gate.acquire_once("worker", "search", f"{i:04x}", "dashed")
            self.assertEqual(lease["status"], "acquired")
            self.gate.release(lease["token"], "ok")
            self.now += 140
        result = self.gate.acquire_once("worker", "search", "ffff", "dashed")
        self.assertEqual(result["reason"], "search budget")
        self.assertEqual(self.gate.status()["searches_last_3600s"], 24)


if __name__ == "__main__":
    unittest.main()
