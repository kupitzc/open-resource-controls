"""Unit tests for atomic claim/release, overlap checks, and sibling worktree paths in audit_lane.py."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import audit_lane


class TestAuditLaneConcurrency(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.lane_root = self.tmp_root / "audit_lane"
        self.missions_dir = self.lane_root / "03_ACTIVE_MISSIONS"
        self.patchers = [
            mock.patch.object(audit_lane, "ROOT", self.tmp_root),
            mock.patch.object(audit_lane, "LANE_ROOT", self.lane_root),
            mock.patch.object(audit_lane, "INBOX_DIR", self.lane_root / "01_FROM_MIRA_INBOX"),
            mock.patch.object(audit_lane, "OUTBOX_DIR", self.lane_root / "02_TO_MIRA_OUTBOX"),
            mock.patch.object(audit_lane, "MISSIONS_DIR", self.missions_dir),
            mock.patch.object(audit_lane, "ARCHIVE_FROM_DIR", self.lane_root / "04_ARCHIVE" / "from_mira"),
            mock.patch.object(audit_lane, "ARCHIVE_TO_DIR", self.lane_root / "04_ARCHIVE" / "to_mira"),
            mock.patch.object(audit_lane, "BOARD_PATH", self.lane_root / "BOARD.md"),
            mock.patch.object(audit_lane, "PROTOCOL_PATH", self.lane_root / "PROTOCOL.md"),
        ]
        for p in self.patchers:
            p.start()
        audit_lane.ensure_dirs()

    def tearDown(self) -> None:
        for p in self.patchers:
            p.stop()
        self._tmp.cleanup()

    def test_atomic_claim_blocks_second_seat_on_same_mission(self) -> None:
        rc1 = audit_lane.cmd_claim(
            "SAMPLE-CORE__DEMO__R01",
            seat="claude",
            repo_path="projects/demo/sample-core",
            owned_files=["README.md"],
        )
        self.assertEqual(rc1, 0)
        rc2 = audit_lane.cmd_claim(
            "SAMPLE-CORE__DEMO__R01",
            seat="neon",
            repo_path="projects/demo/sample-core",
            owned_files=["README.md"],
        )
        self.assertEqual(rc2, 1)
        data = json.loads((self.missions_dir / "SAMPLE-CORE__DEMO__R01" / "MISSION.json").read_text(encoding="utf-8"))
        self.assertEqual(data["owner_seat"], "claude")
        self.assertEqual(data["status"], "in_progress")

    def test_concurrent_race_has_exactly_one_winner(self) -> None:
        barrier = threading.Barrier(8)
        results: list[int] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            barrier.wait()
            rc = audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__RACE__R01",
                seat=f"seat{idx}",
                repo_path="Example_Project",
                owned_files=["AGENTS.md"],
            )
            with lock:
                results.append(rc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(0), 1)
        self.assertEqual(results.count(1), 7)
        self.assertEqual(audit_lane.check_locks(audit_lane.load_missions()), [])

    def test_directory_prefix_overlap_and_rollback(self) -> None:
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__SLICE__R01__A",
                seat="neon",
                repo_path="Example_Project",
                owned_files=["articles/caps_moral_patienthood_2026/"],
            ),
            0,
        )
        rc = audit_lane.cmd_claim(
            "EXAMPLE-PROJECT__SLICE__R01__B",
            seat="claude",
            repo_path="Example_Project",
            owned_files=["articles/caps_moral_patienthood_2026/manuscript.md"],
        )
        self.assertEqual(rc, 1)
        # Rejected mission must be cleanly rolled back
        self.assertFalse((self.missions_dir / "EXAMPLE-PROJECT__SLICE__R01__B" / "MISSION.json").exists())

    def test_sibling_worktrees_allow_parallel_same_repo_branches(self) -> None:
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__BEAST__R01__A",
                seat="neon",
                repo_path="Example_Project",
                git_branch="neon/slice-a",
                git_worktree="Example_Project__wt_neon_slice-a",
                owned_files=["articles/a.md"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__BEAST__R01__B",
                seat="claude",
                repo_path="Example_Project",
                git_branch="claude/slice-b",
                git_worktree="Example_Project__wt_claude_slice-b",
                owned_files=["articles/a.md"],
            ),
            0,
        )
        # Same checkout without worktrees must block differing branches!
        self.assertEqual(
            audit_lane.cmd_claim(
                "SAMPLE-APP__BR__R01__A",
                seat="neon",
                repo_path="projects/demo/sample-app",
                git_branch="main",
                owned_files=["a.py"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "SAMPLE-APP__BR__R01__B",
                seat="claude",
                repo_path="projects/demo/sample-app",
                git_branch="claude/exp",
                owned_files=["b.py"],
            ),
            1,
        )

    def test_singleton_contention_blocks_even_across_worktrees(self) -> None:
        self.assertEqual(
            audit_lane.cmd_claim(
                "SITE__BUILD__R01__A",
                seat="neon",
                repo_path="projects/web/demo-site",
                git_worktree="projects/web/demo-site__wt_neon_a",
                owned_files=["blog/index.html"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "SITE__BUILD__R01__B",
                seat="claude",
                repo_path="projects/web/demo-site",
                git_worktree="projects/web/demo-site__wt_claude_b",
                owned_files=["blog/start-here.html"],
            ),
            1,
        )

    def test_intake_promotion_stale_override_and_release_guards(self) -> None:
        mdir = self.missions_dir / "EXAMPLE-PROJECT__CAPS__R01"
        mdir.mkdir(parents=True)
        mfile = mdir / "MISSION.json"
        mfile.write_text(
            json.dumps(
                {
                    "schema_version": "mira_audit_lane.mission.v1",
                    "mission_id": "EXAMPLE-PROJECT__CAPS__R01",
                    "project": "EXAMPLE-PROJECT",
                    "module": "CAPS",
                    "round": 1,
                    "status": "intake",
                    "repo_path": "Example_Project",
                    "owned_files": ["articles/caps/v1.7.md"],
                    "updated_utc": "2026-12-10T10:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        # Promote intake -> in_progress
        self.assertEqual(audit_lane.cmd_claim("EXAMPLE-PROJECT__CAPS__R01", seat="claude"), 0)
        # Wrong seat cannot release without --force
        self.assertEqual(audit_lane.cmd_release("EXAMPLE-PROJECT__CAPS__R01", status="closed", seat="neon"), 1)
        # Fresh lock cannot be force-stale overridden
        self.assertEqual(
            audit_lane.cmd_claim("EXAMPLE-PROJECT__CAPS__R01", seat="neon", ttl_minutes=60.0, force_stale=True),
            1,
        )
        # Backdate lock 3 hours -> force-stale succeeds
        d = json.loads(mfile.read_text(encoding="utf-8"))
        d["updated_utc"] = (datetime.now(timezone.utc) - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        mfile.write_text(json.dumps(d), encoding="utf-8")
        self.assertEqual(
            audit_lane.cmd_claim("EXAMPLE-PROJECT__CAPS__R01", seat="neon", ttl_minutes=60.0, force_stale=True),
            0,
        )
        # Release to closed, then verify closed cannot be re-claimed
        self.assertEqual(audit_lane.cmd_release("EXAMPLE-PROJECT__CAPS__R01", status="closed", seat="neon"), 0)
        self.assertEqual(audit_lane.cmd_claim("EXAMPLE-PROJECT__CAPS__R01", seat="claude"), 1)

    def test_sibling_worktree_preserves_parent_directory_depth(self) -> None:
        repo_abs, wt_abs, branch = audit_lane.compute_sibling_worktree("projects/demo/sample-app", "Claude", "r02 fix")
        self.assertEqual(repo_abs.parent, wt_abs.parent)
        self.assertEqual(wt_abs.name, "sample-app__wt_claude_r02-fix")
        self.assertEqual(branch, "claude/r02-fix")

    def test_multirepo_claim_collides_with_single_repo_claim(self) -> None:
        # Multi-repo mission with ROOT-relative file paths
        self.assertEqual(
            audit_lane.cmd_claim(
                "SAMPLE-CORE__MULTI__R01",
                seat="neon",
                repo_path="projects/demo/sample-core + projects/web/demo-site",
                owned_files=[
                    "projects/demo/sample-core/docs/DAIRA20_AMENDMENT_V1_1.md",
                    "projects/web/demo-site/index.html",
                ],
            ),
            0,
        )
        # Single-repo claim hitting the first repo's owned file must be rejected and rolled back
        self.assertEqual(
            audit_lane.cmd_claim(
                "SAMPLE-CORE__SINGLE__R01",
                seat="claude",
                repo_path="projects/demo/sample-core",
                owned_files=["docs/DAIRA20_AMENDMENT_V1_1.md"],
            ),
            1,
        )
        self.assertFalse((self.missions_dir / "SAMPLE-CORE__SINGLE__R01" / "MISSION.json").exists())

        # Single-repo claim hitting the second repo's owned file must also be rejected
        self.assertEqual(
            audit_lane.cmd_claim(
                "SITE__SINGLE__R01",
                seat="claude",
                repo_path="projects/web/demo-site",
                owned_files=["index.html"],
            ),
            1,
        )
        self.assertFalse((self.missions_dir / "SITE__SINGLE__R01" / "MISSION.json").exists())

        # Disjoint file in one of the repos on the same branch is allowed
        self.assertEqual(
            audit_lane.cmd_claim(
                "SAMPLE-CORE__DISJOINT__R01",
                seat="claude",
                repo_path="projects/demo/sample-core",
                owned_files=["README.md"],
            ),
            0,
        )
        # Sibling worktree touching the same file stays separate and is allowed
        self.assertEqual(
            audit_lane.cmd_claim(
                "SAMPLE-CORE__WORKTREE__R01",
                seat="claude",
                repo_path="projects/demo/sample-core",
                git_branch="claude/amdt-copy",
                git_worktree="projects/demo/sample-core__wt_claude_amdt",
                owned_files=["docs/DAIRA20_AMENDMENT_V1_1.md"],
            ),
            0,
        )
        # Unprefixed multi-repo file conservatively expands across listed repos and blocks single-repo claims
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__MULTIUNPREF__R01",
                seat="neon",
                repo_path="Example_Project + projects/ai/example-two",
                owned_files=["README.md"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__SINGLEUNPREF__R01",
                seat="claude",
                repo_path="Example_Project",
                owned_files=["README.md"],
            ),
            1,
        )
        self.assertEqual(audit_lane.check_locks(audit_lane.load_missions()), [])

    def test_empty_files_claim_is_rejected(self) -> None:
        # New claim with neither --files nor --shared-files must fail and write nothing
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__EMPTY__R01",
                seat="neon",
                repo_path="Example_Project",
            ),
            1,
        )
        self.assertFalse((self.missions_dir / "EXAMPLE-PROJECT__EMPTY__R01").exists())

        # Blank/whitespace-only entries must also be rejected
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__BLANK__R01",
                seat="neon",
                repo_path="Example_Project",
                owned_files=["", "   "],
            ),
            1,
        )
        self.assertFalse((self.missions_dir / "EXAMPLE-PROJECT__BLANK__R01").exists())

        # Existing intake mission with empty file lists cannot be promoted without specifying files
        mdir = self.missions_dir / "EXAMPLE-PROJECT__EMPTYINT__R01"
        mdir.mkdir(parents=True)
        mfile = mdir / "MISSION.json"
        mfile.write_text(
            json.dumps(
                {
                    "schema_version": "mira_audit_lane.mission.v1",
                    "mission_id": "EXAMPLE-PROJECT__EMPTYINT__R01",
                    "project": "EXAMPLE-PROJECT",
                    "module": "EMPTYINT",
                    "round": 1,
                    "status": "intake",
                    "repo_path": "Example_Project",
                    "owned_files": [],
                    "shared_files": [],
                    "updated_utc": "2026-12-10T10:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(audit_lane.cmd_claim("EXAMPLE-PROJECT__EMPTYINT__R01", seat="claude"), 1)
        self.assertEqual(json.loads(mfile.read_text(encoding="utf-8"))["status"], "intake")

        # Hand-edited in_progress mission with no files is flagged by check_locks()
        d = json.loads(mfile.read_text(encoding="utf-8"))
        d["status"] = "in_progress"
        mfile.write_text(json.dumps(d), encoding="utf-8")
        errs = audit_lane.check_locks(audit_lane.load_missions())
        self.assertTrue(any("EMPTY CLAIM" in e and "EXAMPLE-PROJECT__EMPTYINT__R01" in e for e in errs))
        mfile.unlink()

        # Shared-files-only claim is accepted and protects the shared target
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__SHAREDONLY__R01",
                seat="neon",
                repo_path=".",
                shared_files=["PORTFOLIO.md"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__SHAREDONLY__R02",
                seat="claude",
                repo_path=".",
                owned_files=["PORTFOLIO.md"],
            ),
            1,
        )

    def test_root_dot_repo_collides_with_subdir_repo_and_keeps_worktrees_separate(self) -> None:
        # --repo . with Example_Project/AGENTS.md collides with --repo Example_Project with AGENTS.md
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__ROOTDOT__R01",
                seat="neon",
                repo_path=".",
                owned_files=["Example_Project/AGENTS.md"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__SUBDIR__R01",
                seat="claude",
                repo_path="Example_Project",
                owned_files=["AGENTS.md"],
            ),
            1,
        )
        self.assertFalse((self.missions_dir / "EXAMPLE-PROJECT__SUBDIR__R01" / "MISSION.json").exists())

        # Reverse order: --repo Example_Project first, then --repo . and --repo ./ both collide
        self.assertEqual(audit_lane.cmd_release("COCKPIT__ROOTDOT__R01", status="closed", seat="neon"), 0)
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__SUBDIR__R02",
                seat="claude",
                repo_path="Example_Project",
                owned_files=["AGENTS.md"],
            ),
            0,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__ROOTDOT__R02",
                seat="neon",
                repo_path=".",
                owned_files=["Example_Project/AGENTS.md"],
            ),
            1,
        )
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__ROOTDOT__R03",
                seat="neon",
                repo_path="./",
                owned_files=["./Example_Project/AGENTS.md"],
            ),
            1,
        )

        # Sibling worktree for Example_Project remains separate from canonical Example_Project
        self.assertEqual(
            audit_lane.cmd_claim(
                "EXAMPLE-PROJECT__WTSEP__R01",
                seat="neon",
                repo_path="Example_Project",
                git_branch="neon/agents-wt",
                git_worktree="Example_Project__wt_neon_agents",
                owned_files=["AGENTS.md"],
            ),
            0,
        )
        # But --repo . pointing directly inside that sibling worktree collides with the worktree claim
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__WTCOLLIDE__R01",
                seat="claude",
                repo_path=".",
                owned_files=["Example_Project__wt_neon_agents/AGENTS.md"],
            ),
            1,
        )

        # --repo . editing cockpit root tools/ does NOT collide with a different-branch mission in Example_Project
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__TOOLS__R01",
                seat="neon",
                repo_path=".",
                git_branch="main",
                owned_files=["tools/audit_lane.py"],
            ),
            0,
        )
        # --repo . editing a file inside Example_Project on a different branch DOES collide on branch
        self.assertEqual(
            audit_lane.cmd_claim(
                "COCKPIT__BRCOLLIDE__R01",
                seat="neon",
                repo_path=".",
                git_branch="neon/other-branch",
                owned_files=["Example_Project/README.md"],
            ),
            1,
        )
        self.assertEqual(audit_lane.check_locks(audit_lane.load_missions()), [])


if __name__ == "__main__":
    unittest.main()
