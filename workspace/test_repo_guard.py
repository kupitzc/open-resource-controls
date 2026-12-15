import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from repo_guard import inspect


class PublicHistoryTest(unittest.TestCase):
    def test_history_and_receipt(self):
        policy = json.loads(Path(__file__).with_name("example-policy.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.org",
                     "-c", "commit.gpgsign=false", "-C", str(root), *args],
                    stderr=subprocess.DEVNULL,
                )
            git("init", "-q")
            (root / "guide.txt").write_text("Public sample", encoding="utf-8")
            git("add", "guide.txt")
            git("commit", "-qm", "Public fixture")
            self.assertEqual(inspect(root, policy), [])
            self.assertTrue(inspect(root, {**policy, "approved_commit": "0" * 40}))
            # Missing origin remote with allowed_remote policy returns clean finding (no crash)
            self.assertEqual(
                inspect(root, {**policy, "allowed_remote": "https://example.org/second.git"}),
                ["Push destination differs from the release receipt"],
            )
            git("remote", "add", "origin", "https://example.org/first.git")
            self.assertTrue(inspect(root, {**policy, "allowed_remote": "https://example.org/second.git"}))
            (root / "accounts").mkdir()
            (root / "accounts/sample.txt").write_text("Synthetic history fixture", encoding="utf-8")
            git("add", "accounts/sample.txt")
            git("commit", "-qm", "Restricted fixture")
            git("rm", "-q", "accounts/sample.txt")
            git("commit", "-qm", "Remove fixture")
            self.assertTrue(any("accounts/sample.txt" in m for m in inspect(root, policy)))
