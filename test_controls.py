"""Offline examples using invented labels, injected telemetry and a temporary ledger."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from mission_budget import BudgetUnresolved, MissionLedger
from resource_governor import ResourceGovernor


class LocalControlsTests(unittest.TestCase):
    def test_charge_and_reopen(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "example.sqlite"
            ledger = MissionLedger(db)
            session = ledger.start_session()
            request = ledger.reserve("benchmark", "example-model", 1)
            with self.assertRaises(BudgetUnresolved):
                ledger.reserve("benchmark", "example-model", 1)
            ledger.finish(request, "DONE")
            ledger.end_session(session)
            reopened = MissionLedger(db)
            self.assertEqual(reopened.snapshot()["used"]["requests"], 1)

    def test_refuse_low_memory(self):
        governor = ResourceGovernor(sample=lambda: {"wsl": {"MemAvailable_mib": 10}})
        self.assertFalse(governor.select("deep")["admitted"])

    def test_deep_steady_state_does_not_force_reload(self):
        healthy = {
            "wsl": {"MemAvailable_mib": 16384},
            "gpu": {"used_mib": 1000, "free_mib": 22000, "temperature_c": 55, "utilization_percent": 10},
            "host": {"status": "NOT_CONFIGURED"},
        }
        now = [100.0]
        governor = ResourceGovernor(sample=lambda: healthy, clock=lambda: now[0])
        first = governor.select("deep", loaded=False)
        self.assertTrue(first["admitted"])
        self.assertEqual(first["profile"], "deep")
        self.assertFalse(first["requires_reload"])
        # Same profile while already loaded must NOT request a redundant reload
        steady = governor.select("deep", loaded=True)
        self.assertTrue(steady["admitted"])
        self.assertEqual(steady["profile"], "deep")
        self.assertFalse(steady["requires_reload"])
        # Switching to background after cooldown while loaded SHOULD request reload
        now[0] += 120.0
        governor.set_mode("background")
        switched = governor.select("deep", loaded=True)
        self.assertTrue(switched["admitted"])
        self.assertEqual(switched["profile"], "background")
        self.assertTrue(switched["requires_reload"])

    def test_run_trusted_fixture(self):
        script = Path(__file__).with_name("python_worker.py")
        request = {"mode": "run", "sources": {"example": "print(2 + 3)"}, "entry": "example"}
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(script)], input=json.dumps(request),
            text=True, capture_output=True, timeout=10, check=True,
        )
        self.assertEqual(result.stdout.strip(), "5")


if __name__ == "__main__":
    unittest.main()
