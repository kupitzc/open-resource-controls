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
