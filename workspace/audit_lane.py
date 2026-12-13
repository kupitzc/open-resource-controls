"""Manage local research missions, claims, delivery packets and the review board."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from workspace_lock import file_lock
import fnmatch
import hashlib
import json
import os
import posixpath
import re
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

ROOT = Path(os.environ.get("HZM_ROOT", Path.cwd())).resolve()
LANE_ROOT = ROOT / "audit_lane"
INBOX_DIR = LANE_ROOT / "01_FROM_MIRA_INBOX"
OUTBOX_DIR = LANE_ROOT / "02_TO_MIRA_OUTBOX"
MISSIONS_DIR = LANE_ROOT / "03_ACTIVE_MISSIONS"
ARCHIVE_FROM_DIR = LANE_ROOT / "04_ARCHIVE" / "from_mira"
ARCHIVE_TO_DIR = LANE_ROOT / "04_ARCHIVE" / "to_mira"
BOARD_PATH = LANE_ROOT / "BOARD.md"
PROTOCOL_PATH = LANE_ROOT / "PROTOCOL.md"
DRIVE_MANIFEST_PATH = LANE_ROOT / "DRIVE_MANIFEST.json"

MISSION_ID_RE = re.compile(r"^[A-Z0-9-]+__[A-Z0-9-]+__R\d{2}(?:__[A-Z0-9-]+)?$")
OUTBOX_ZIP_RE = re.compile(r"^[A-Z0-9-]+__[A-Z0-9-]+__R\d{2}__TO_MIRA__\d{4}-\d{2}-\d{2}\.zip$")
SINGLETON_PATHS = (
    "audit_lane/BOARD.md",
    "audit_lane/TRIAD_PACK.md",
    "projects/web/demo-site/blog/",
    "projects/web/demo-site/sitemap.xml",
)
CLAIM_LOCK_TIMEOUT_SECONDS = 3.0

VALID_STATUSES = {
    "intake",
    "in_progress",
    "ready_for_mira",
    "awaiting_mira",
    "closed",
}

TEXT_EXTENSIONS = {
    ".py", ".md", ".txt", ".json", ".csv", ".yaml", ".yml",
    ".toml", ".patch", ".diff", ".html", ".sh", ".ps1",
}

FORBIDDEN_ZIP_CONTENT_PATTERNS = [
    (r"(?i)[a-z]:[/\\]users[/\\][^/\\\s]+[/\\](?:downloads|documents)[/\\]", "Personal workspace path"),
    (r"local_private", "Local-only private directory reference"),
    (r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY", "Private cryptographic key"),
    (r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,})\b", "Secret API token"),
]


def ensure_dirs() -> None:
    for d in (INBOX_DIR, OUTBOX_DIR, MISSIONS_DIR, ARCHIVE_FROM_DIR, ARCHIVE_TO_DIR):
        d.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_missions() -> list[tuple[Path, dict]]:
    ensure_dirs()
    missions: list[tuple[Path, dict]] = []
    for mdir in sorted(MISSIONS_DIR.iterdir()):
        if not mdir.is_dir():
            continue
        mfile = mdir / "MISSION.json"
        if not mfile.is_file():
            continue
        data = json.loads(mfile.read_text(encoding="utf-8"))
        missions.append((mfile, data))
    return missions


def _norm_rel(path_str: str) -> str:
    s = str(path_str or "").strip().replace("\\", "/")
    if not s:
        return ""
    while s.startswith("./"):
        s = s[2:]
    if not s:
        return "."
    return s


def _strip_root_prefix(posix_path: str) -> tuple[str | None, bool]:
    """If posix_path is absolute, return (rel_to_ROOT, True) or (None, True) if outside ROOT."""
    is_abs = bool(re.match(r"^[A-Za-z]:/", posix_path)) or posix_path.startswith("/")
    if not is_abs:
        return posix_path, False
    norm_abs = posixpath.normpath(posix_path)
    root_posix = ROOT.resolve().as_posix().rstrip("/")
    if norm_abs.lower() == root_posix.lower():
        return ".", True
    if norm_abs.lower().startswith(root_posix.lower() + "/"):
        return norm_abs[len(root_posix) + 1:], True
    return None, True


def _canonical_root_rel(raw_path: str, base_rel: str | None = None) -> tuple[str | None, str | None]:
    """Resolve raw_path (optionally anchored at ROOT-relative base_rel) to a canonical POSIX path under ROOT."""
    s = str(raw_path or "").strip().replace("\\", "/")
    if not s:
        return None, None
    rel_or_none, is_abs = _strip_root_prefix(s)
    if is_abs:
        if rel_or_none is None:
            return None, f"path '{raw_path}' lies outside workspace root '{ROOT}'"
        norm = posixpath.normpath(rel_or_none)
    else:
        if base_rel and base_rel not in ("", "."):
            norm = posixpath.normpath(f"{base_rel}/{s}")
        else:
            norm = posixpath.normpath(s)
    if norm == ".." or norm.startswith("../"):
        return None, f"path '{raw_path}' (base='{base_rel or '.'}') escapes workspace root '{ROOT}'"
    return norm, None


def _has_prefix(path_norm: str, prefix_norm: str) -> bool:
    if not prefix_norm or prefix_norm == ".":
        return False
    p = path_norm.lower().rstrip("/")
    pre = prefix_norm.lower().rstrip("/")
    return p == pre or p.startswith(pre + "/")


def _split_repos(repo_path: str | None) -> tuple[list[str], list[str]]:
    raw = str(repo_path or "").strip()
    if not raw:
        return [], []
    repos: list[str] = []
    errors: list[str] = []
    for part in re.split(r"\s*[+,;&|]\s*", raw):
        part = part.strip()
        if not part:
            continue
        canon, err = _canonical_root_rel(part)
        if err:
            errors.append(err)
        elif canon and canon not in repos:
            repos.append(canon)
    return repos, errors


def _resolve_file_paths(
    repos: list[str],
    worktree: str | None,
    raw_file: str,
) -> tuple[list[str], list[str], list[str]]:
    """Resolve a mission file entry to (workspace_paths, logical_canonical_paths, errors) under ROOT.

    - Workspace paths anchor files inside `worktree` when set (keeping sibling worktrees separate)
      or inside their canonical `ROOT`-relative repo path(s) when `worktree` is None.
    - Logical canonical paths also map worktree files back to their canonical `repo_path` so
      SINGLETON_PATHS remain mutually exclusive even across sibling worktrees.
    """
    s = str(raw_file or "").strip().replace("\\", "/")
    if not s:
        return [], [], []
    rel_or_none, is_abs = _strip_root_prefix(s)
    if is_abs:
        if rel_or_none is None:
            return [], [], [f"path '{raw_file}' lies outside workspace root '{ROOT}'"]
        canon = posixpath.normpath(rel_or_none)
        if canon == ".." or canon.startswith("../"):
            return [], [], [f"path '{raw_file}' escapes workspace root '{ROOT}'"]
        logical = [canon]
        if worktree and _has_prefix(canon, worktree):
            rel_in_wt = canon[len(worktree):].lstrip("/") or "."
            for r in repos:
                lg, lg_err = _canonical_root_rel(rel_in_wt, base_rel=None if r == "." else r)
                if not lg_err and lg and lg not in logical:
                    logical.append(lg)
        return [canon], logical, []

    raw_clean = _norm_rel(raw_file)

    if worktree:
        if _has_prefix(raw_clean, worktree):
            ws, err = _canonical_root_rel(raw_clean)
            rel_in_wt = raw_clean[len(worktree):].lstrip("/") or "."
        else:
            ws, err = _canonical_root_rel(raw_file, base_rel=worktree)
            rel_in_wt = raw_file
        if err or not ws:
            return [], [], [err or f"invalid path '{raw_file}'"]
        logical = [ws]
        for r in repos:
            if _has_prefix(_norm_rel(rel_in_wt), r):
                lg, lg_err = _canonical_root_rel(_norm_rel(rel_in_wt))
            else:
                lg, lg_err = _canonical_root_rel(rel_in_wt, base_rel=None if r == "." else r)
            if not lg_err and lg and lg not in logical:
                logical.append(lg)
        return [ws], logical, []

    # Canonical checkout (no worktree)
    if not repos or repos == ["."]:
        ws, err = _canonical_root_rel(raw_file)
        if err or not ws:
            return [], [], [err or f"invalid path '{raw_file}'"]
        return [ws], [ws], []

    if len(repos) == 1:
        r = repos[0]
        if _has_prefix(raw_clean, r):
            # Treat already-prefixed path as ROOT-relative unless a literal nested copy exists only inside r.
            try:
                nested_only = (ROOT / r / raw_clean).exists() and not (ROOT / raw_clean).exists()
            except OSError:
                nested_only = False
            if nested_only:
                ws, err = _canonical_root_rel(raw_file, base_rel=r)
            else:
                ws, err = _canonical_root_rel(raw_clean)
        else:
            ws, err = _canonical_root_rel(raw_file, base_rel=r)
        if err or not ws:
            return [], [], [err or f"invalid path '{raw_file}'"]
        return [ws], [ws], []

    # Multi-repo canonical claim: if already prefixed with a listed repo, resolve directly;
    # otherwise conservatively expand across every listed repo so unprefixed entries cannot bypass single-repo locks.
    for r in repos:
        if _has_prefix(raw_clean, r):
            ws, err = _canonical_root_rel(raw_clean)
            if err or not ws:
                return [], [], [err or f"invalid path '{raw_file}'"]
            return [ws], [ws], []

    if "." in repos:
        ws, err = _canonical_root_rel(raw_file)
        if err or not ws:
            return [], [], [err or f"invalid path '{raw_file}'"]
        return [ws], [ws], []

    ws_paths: list[str] = []
    errs: list[str] = []
    for r in repos:
        ws, err = _canonical_root_rel(raw_file, base_rel=r)
        if err:
            errs.append(err)
        elif ws and ws not in ws_paths:
            ws_paths.append(ws)
    if not ws_paths and errs:
        return [], [], errs
    return ws_paths, list(ws_paths), []


def _paths_overlap(a: str, b: str) -> bool:
    """Return True if two canonical ROOT-relative paths are identical, nested, or glob-matched."""
    na = _norm_rel(a).lower().rstrip("/")
    nb = _norm_rel(b).lower().rstrip("/")
    if not na or not nb:
        return False
    if na == "." or nb == ".":
        return True
    if na == nb:
        return True
    if nb.startswith(na + "/") or na.startswith(nb + "/"):
        return True
    if any(ch in na for ch in "*?[") and fnmatch.fnmatchcase(nb, na):
        return True
    if any(ch in nb for ch in "*?[") and fnmatch.fnmatchcase(na, nb):
        return True
    return False


def _matching_singletons(logical_paths: list[str], raw_file: str) -> set[str]:
    hits: set[str] = set()
    candidates = list(logical_paths)
    raw_clean = _norm_rel(raw_file)
    if raw_clean:
        candidates.append(raw_clean)
    for cand in candidates:
        for sp in SINGLETON_PATHS:
            if _paths_overlap(cand, sp):
                hits.add(sp)
    return hits


@contextmanager
def _claim_mutex(timeout_sec: float = CLAIM_LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Serialize claim updates with the public single-host kernel lock."""
    ensure_dirs()
    with file_lock(MISSIONS_DIR / ".claim.lock", timeout_sec=timeout_sec):
        yield


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 4:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.02)


def _parse_mission_id(mission_id: str) -> tuple[str, str, int]:
    parts = mission_id.split("__")
    project = parts[0]
    module = parts[1] if len(parts) < 4 else f"{parts[1]}__{parts[3]}"
    round_num = int(parts[2][1:])
    return project, module, round_num


def check_locks(missions: list[tuple[Path, dict]]) -> list[str]:
    errors: list[str] = []
    # Track active: (mission_id, checkout_roots, branch, ws_owned, ws_shared, singletons)
    active: list[tuple[str, set[str], str, list[str], list[str], set[str]]] = []

    for mfile, m in missions:
        mid = m.get("mission_id", mfile.parent.name)
        if not MISSION_ID_RE.match(mid):
            errors.append(f"{mfile}: invalid mission_id '{mid}' (expected <PROJECT>__<MODULE>__R<NN>[__<SLICE>])")
        status = m.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{mfile}: invalid status '{status}'")
        if status != "in_progress":
            continue

        repos, repo_errs = _split_repos(m.get("repo_path"))
        for re_err in repo_errs:
            errors.append(f"{mid}: invalid repo_path ({re_err})")

        raw_wt = str(m.get("git_worktree") or "").strip()
        worktree: str | None = None
        if raw_wt:
            wt_canon, wt_err = _canonical_root_rel(raw_wt)
            if wt_err:
                errors.append(f"{mid}: invalid git_worktree ({wt_err})")
            elif wt_canon == ".":
                errors.append(f"{mid}: invalid git_worktree '{raw_wt}' (cannot be workspace root '.')")
            else:
                worktree = wt_canon

        branch = str(m.get("git_branch") or "main").strip()
        raw_owned = [_norm_rel(f) for f in (m.get("owned_files") or []) if _norm_rel(f)]
        raw_shared = [_norm_rel(f) for f in (m.get("shared_files") or []) if _norm_rel(f)]

        if not raw_owned and not raw_shared:
            errors.append(
                f"EMPTY CLAIM on {mid}: status is in_progress with no owned_files or shared_files "
                "(empty claims protect nothing; specify --files or --shared-files)"
            )
            continue

        ws_owned: list[str] = []
        ws_shared: list[str] = []
        singletons: set[str] = set()

        for f in raw_owned:
            ws_list, logical_list, f_errs = _resolve_file_paths(repos, worktree, f)
            for fe in f_errs:
                errors.append(f"{mid}: invalid owned_file '{f}' ({fe})")
            for wp in ws_list:
                if wp not in ws_owned:
                    ws_owned.append(wp)
            singletons.update(_matching_singletons(logical_list, f))

        for f in raw_shared:
            ws_list, logical_list, f_errs = _resolve_file_paths(repos, worktree, f)
            for fe in f_errs:
                errors.append(f"{mid}: invalid shared_file '{f}' ({fe})")
            for wp in ws_list:
                if wp not in ws_shared:
                    ws_shared.append(wp)
            singletons.update(_matching_singletons(logical_list, f))

        if worktree:
            checkout_roots = {worktree.lower()}
        else:
            checkout_roots = {r.lower() for r in repos if r and r != "."}

        active.append((mid, checkout_roots, branch, ws_owned, ws_shared, singletons))

    for i in range(len(active)):
        mid_a, roots_a, br_a, own_a, sh_a, sing_a = active[i]
        all_a = own_a + sh_a
        for j in range(i + 1, len(active)):
            mid_b, roots_b, br_b, own_b, sh_b, sing_b = active[j]
            all_b = own_b + sh_b

            # 1. Singleton generated targets cannot be edited concurrently even across worktrees.
            for sp in sorted(sing_a & sing_b):
                errors.append(
                    f"SINGLETON CONTENTION on {sp}: active in {mid_a} and {mid_b} "
                    "(only one Integrator may build/write generated singletons at a time)"
                )

            # 2. Same working tree cannot simultaneously run two different branches.
            if br_a != br_b:
                colliding_roots = set(roots_a & roots_b)
                if not roots_a and roots_b:
                    for rb in roots_b:
                        if any(_paths_overlap(fa, rb) for fa in all_a):
                            colliding_roots.add(rb)
                if not roots_b and roots_a:
                    for ra in roots_a:
                        if any(_paths_overlap(fb, ra) for fb in all_b):
                            colliding_roots.add(ra)
                for sr in sorted(colliding_roots):
                    errors.append(
                        f"BRANCH COLLISION on {sr}: {mid_a} ({br_a}) vs {mid_b} ({br_b}) "
                        "(use a sibling git worktree for parallel branch edits)"
                    )

            # 3. Overlapping owned/shared files by full canonical path under workspace root
            #    (sibling worktrees resolve to distinct paths under ROOT and stay separate).
            for fa in own_a:
                for fb in own_b:
                    if _paths_overlap(fa, fb):
                        errors.append(f"OWNED-FILE COLLISION on {fa} vs {fb}: claimed by {mid_a}, {mid_b}")
                for fb in sh_b:
                    if _paths_overlap(fa, fb):
                        errors.append(f"OWNED/SHARED COLLISION on {fa} vs {fb}: claimed by {mid_a}, {mid_b}")
            for fa in sh_a:
                for fb in own_b:
                    if _paths_overlap(fa, fb):
                        errors.append(f"OWNED/SHARED COLLISION on {fa} vs {fb}: claimed by {mid_a}, {mid_b}")
                for fb in sh_b:
                    if _paths_overlap(fa, fb):
                        errors.append(
                            f"SHARED-FILE CONTENTION on {fa} vs {fb}: active in {mid_a}, {mid_b} "
                            "(use a sibling git worktree or serialize edits)"
                        )
    return sorted(set(errors))


def cmd_claim(
    mission_id: str,
    seat: str,
    owner_thread: str | None = None,
    repo_path: str | None = None,
    owned_files: list[str] | None = None,
    shared_files: list[str] | None = None,
    git_branch: str | None = None,
    git_worktree: str | None = None,
    summary: str | None = None,
    base_commit: str | None = None,
    ttl_minutes: float = 120.0,
    force_stale: bool = False,
    refresh: bool = False,
) -> int:
    """Atomically claim a mission lock (status='in_progress') before editing any repo."""
    if not MISSION_ID_RE.match(mission_id):
        print(
            f"ERROR: Invalid mission_id '{mission_id}' (expected <PROJECT>__<MODULE>__R<NN>[__<SLICE>])",
            file=sys.stderr,
        )
        return 1
    clean_seat = seat.strip().lower()
    if not clean_seat:
        print("ERROR: --seat must be non-empty (e.g. neon, claude, mira, pip).", file=sys.stderr)
        return 1
    owner = (owner_thread or clean_seat).strip()
    now = datetime.now(timezone.utc)
    now_utc = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    with _claim_mutex():
        mdir = MISSIONS_DIR / mission_id
        mfile = mdir / "MISSION.json"
        existed = mfile.is_file()
        prior_text = mfile.read_text(encoding="utf-8") if existed else None

        if existed:
            data = json.loads(prior_text or "{}")
            cur_status = data.get("status")
            cur_owner = str(data.get("owner_thread") or data.get("owner_seat") or "unassigned")
            if cur_status == "in_progress":
                same_owner = cur_owner == owner and str(data.get("owner_seat") or clean_seat).lower() == clean_seat
                if same_owner and refresh:
                    pass
                else:
                    age_min = None
                    if data.get("updated_utc"):
                        try:
                            prev_dt = datetime.fromisoformat(str(data["updated_utc"]).replace("Z", "+00:00"))
                            age_min = (now - prev_dt).total_seconds() / 60.0
                        except ValueError:
                            age_min = None
                    if force_stale and age_min is not None and age_min >= ttl_minutes:
                        print(
                            f"WARN: Overriding stale lock on {mission_id} "
                            f"(previous owner={cur_owner}, age={age_min:.1f}m >= ttl={ttl_minutes:.1f}m)."
                        )
                    else:
                        age_str = f"{age_min:.1f}m ago" if age_min is not None else "unknown age"
                        print(
                            f"LOCKED: {mission_id} is already in_progress "
                            f"(owner={cur_owner}, seat={data.get('owner_seat', '?')}, updated={data.get('updated_utc', '?')}, {age_str}). "
                            "Stay read-only on these files.",
                            file=sys.stderr,
                        )
                        return 1
            elif cur_status != "intake":
                print(
                    f"ERROR: {mission_id} has status '{cur_status}' (only new or 'intake' missions can be claimed; "
                    "open the next round R<NN+1> instead).",
                    file=sys.stderr,
                )
                return 1
        else:
            if not repo_path:
                print("ERROR: --repo is required when claiming a new mission.", file=sys.stderr)
                return 1
            project, module, round_num = _parse_mission_id(mission_id)
            data = {
                "schema_version": "mira_audit_lane.mission.v1",
                "mission_id": mission_id,
                "project": project,
                "module": module,
                "round": round_num,
                "status": "intake",
                "summary": "",
                "repo_path": _norm_rel(repo_path),
                "git_branch": git_branch or "main",
                "git_worktree": None,
                "base_commit": base_commit,
                "result_commit": None,
                "owner_thread": None,
                "owner_seat": None,
                "owned_files": [],
                "shared_files": [],
                "from_mira_archive": None,
                "to_mira_zip": None,
                "to_mira_sha256": None,
                "drive_file_id": None,
                "updated_utc": now_utc,
            }

        # Apply claim updates
        data["status"] = "in_progress"
        data["owner_seat"] = clean_seat
        data["owner_thread"] = owner
        if repo_path:
            data["repo_path"] = _norm_rel(repo_path)
        if git_branch:
            data["git_branch"] = git_branch
        if git_worktree is not None:
            data["git_worktree"] = _norm_rel(git_worktree) or None
        if summary:
            data["summary"] = summary
        if base_commit:
            data["base_commit"] = base_commit
        if owned_files:
            merged_own = list(dict.fromkeys([*(_norm_rel(f) for f in (data.get("owned_files") or [])), *(_norm_rel(f) for f in owned_files)]))
            data["owned_files"] = [f for f in merged_own if f]
        else:
            data["owned_files"] = [f for f in (_norm_rel(x) for x in (data.get("owned_files") or [])) if f]
        if shared_files:
            merged_sh = list(dict.fromkeys([*(_norm_rel(f) for f in (data.get("shared_files") or [])), *(_norm_rel(f) for f in shared_files)]))
            data["shared_files"] = [f for f in merged_sh if f]
        else:
            data["shared_files"] = [f for f in (_norm_rel(x) for x in (data.get("shared_files") or [])) if f]
        data["updated_utc"] = now_utc

        if not data["owned_files"] and not data["shared_files"]:
            print(
                "ERROR: Claim rejected — at least one --files or --shared-files path is required "
                "(empty claims protect nothing).",
                file=sys.stderr,
            )
            return 1

        # Write tentatively and validate global locks; roll back immediately on any collision.
        mdir.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(mfile, data)
        lock_errors = check_locks(load_missions())
        if lock_errors:
            if existed and prior_text is not None:
                mfile.write_text(prior_text, encoding="utf-8")
            else:
                mfile.unlink(missing_ok=True)
                try:
                    mdir.rmdir()
                except OSError:
                    pass
            for err in lock_errors:
                print(f"COLLISION: {err}", file=sys.stderr)
            print("CLAIM REJECTED: Stay read-only or use a disjoint file slice / sibling git worktree.", file=sys.stderr)
            return 1

    print(
        f"CLAIMED: {mission_id} | seat={clean_seat} | owner={owner} | "
        f"repo={data.get('repo_path')} | branch={data.get('git_branch')} | worktree={data.get('git_worktree') or 'canonical'}"
    )
    return 0


def cmd_release(
    mission_id: str,
    status: str = "ready_for_mira",
    seat: str | None = None,
    result_commit: str | None = None,
    summary: str | None = None,
    force: bool = False,
) -> int:
    """Release an active mission claim to ready_for_mira, awaiting_mira, intake, or closed."""
    if status not in (VALID_STATUSES - {"in_progress"}):
        print(f"ERROR: Invalid release status '{status}' (expected intake, ready_for_mira, awaiting_mira, or closed).", file=sys.stderr)
        return 1
    with _claim_mutex():
        mfile = MISSIONS_DIR / mission_id / "MISSION.json"
        if not mfile.is_file():
            print(f"ERROR: Mission not found: {mfile}", file=sys.stderr)
            return 1
        data = json.loads(mfile.read_text(encoding="utf-8"))
        cur_seat = str(data.get("owner_seat") or "").lower()
        if seat and cur_seat and cur_seat != seat.strip().lower() and not force:
            print(
                f"ERROR: {mission_id} is owned by seat '{cur_seat}', not '{seat.strip().lower()}'. "
                "Pass --force only if taking over an abandoned mission.",
                file=sys.stderr,
            )
            return 1
        data["status"] = status
        if result_commit:
            data["result_commit"] = result_commit
        if summary:
            data["summary"] = summary
        if status == "intake":
            data["owner_seat"] = None
            data["owner_thread"] = None
        data["updated_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _atomic_write_json(mfile, data)
    print(f"RELEASED: {mission_id} -> status={status}" + (f" | commit={result_commit}" if result_commit else ""))
    return 0


def compute_sibling_worktree(repo_rel_path: str, seat: str, slug: str) -> tuple[Path, Path, str]:
    """Compute a same-depth sibling git worktree path so relative sibling paths (e.g. ../sample-core) stay valid."""
    clean_rel = _norm_rel(repo_rel_path).rstrip("/")
    repo_abs = (ROOT / clean_rel).resolve()
    clean_seat = re.sub(r"[^a-z0-9-]+", "-", seat.strip().lower()).strip("-") or "seat"
    clean_slug = re.sub(r"[^a-z0-9-]+", "-", slug.strip().lower()).strip("-") or "task"
    wt_name = f"{repo_abs.name}__wt_{clean_seat}_{clean_slug}"
    wt_abs = repo_abs.parent / wt_name
    branch = f"{clean_seat}/{clean_slug}"
    return repo_abs, wt_abs, branch


def verify_zip(zip_path: Path) -> tuple[list[str], list[str], dict]:
    errors: list[str] = []
    warnings: list[str] = []
    info: dict = {"path": str(zip_path), "files": 0, "size_bytes": 0, "sha256": None}

    if not zip_path.is_file():
        return [f"ZIP does not exist: {zip_path}"], warnings, info

    if not OUTBOX_ZIP_RE.match(zip_path.name):
        errors.append(
            f"Filename '{zip_path.name}' does not match <PROJECT>__<MODULE>__R<NN>__TO_MIRA__<YYYY-MM-DD>.zip"
        )

    info["size_bytes"] = zip_path.stat().st_size
    info["sha256"] = sha256_file(zip_path)

    with zipfile.ZipFile(zip_path, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            errors.append(f"Corrupt ZIP member: {bad_member}")
        names = [zi.filename for zi in zf.infolist() if not zi.is_dir()]
        info["files"] = len(names)

        has_manifest = any(Path(n).name == "PACKET_MANIFEST.json" for n in names)
        has_report = any(
            Path(n).name == "RETURN_REPORT.md"
            or "RETURN_REPORT" in Path(n).name.upper()
            or "AUDIT_SUMMARY" in Path(n).name.upper()
            or "README.md" == Path(n).name
            for n in names
        )
        if not has_manifest:
            warnings.append("Missing PACKET_MANIFEST.json (recommended by mira_audit_lane.packet.v1)")
        if not has_report:
            warnings.append("Missing RETURN_REPORT.md / README.md summary inside ZIP")

        for zi in zf.infolist():
            if zi.is_dir():
                continue
            ext = Path(zi.filename).suffix.lower()
            if ext not in TEXT_EXTENSIONS:
                continue
            if zi.file_size > 15 * 1024 * 1024:
                continue
            raw = zf.read(zi.filename).decode("utf-8", errors="replace")
            for pat, label in FORBIDDEN_ZIP_CONTENT_PATTERNS:
                if re.search(pat, raw):
                    errors.append(f"{zi.filename}: {label} (matched /{pat}/)")

    return errors, warnings, info


def render_board(missions: list[tuple[Path, dict]]) -> str:
    ensure_dirs()
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    inbox_files = sorted(p for p in INBOX_DIR.iterdir() if p.is_file())
    outbox_files = sorted(p for p in OUTBOX_DIR.iterdir() if p.is_file())
    lock_errors = check_locks(missions)

    drive_note = ""
    if DRIVE_MANIFEST_PATH.is_file():
        dm = json.loads(DRIVE_MANIFEST_PATH.read_text(encoding="utf-8"))
        if dm.get("root_url"):
            drive_note = f" · **Google Drive:** `{dm.get('root_name', 'TEAM_AUDIT_LANE')}` ({dm['root_url']})"

    lines = [
        "# The Zone (Daaaanger Zooone) · Harmonizer Interfacing Board",
        "",
        f"**Updated:** {now_utc} · **Local:** `audit_lane`{drive_note} · **Protocol:** [PROTOCOL.md](PROTOCOL.md)",
        "",
        "## 1. Ready for Mira (`02_TO_MIRA_OUTBOX\\`)",
        "",
    ]
    if outbox_files:
        lines.append("| File (Drag & Drop to Mira) | Size | SHA-256 (short) | Naming Check |")
        lines.append("|---|---:|---|---|")
        for f in outbox_files:
            kb = f.stat().st_size / 1024.0
            h = sha256_file(f)[:12]
            ok = "OK" if OUTBOX_ZIP_RE.match(f.name) else "NON-STANDARD"
            lines.append(f"| `{f.name}` | {kb:.1f} KB | `{h}` | {ok} |")
    else:
        lines.append("_Outbox is empty — nothing currently waiting to upload._")

    lines.extend([
        "",
        "## 2. Waiting in Inbox from Mira (`01_FROM_MIRA_INBOX\\`)",
        "",
    ])
    if inbox_files:
        lines.append("| File Dropped from Mira | Size | Modified |")
        lines.append("|---|---:|---|")
        for f in inbox_files:
            kb = f.stat().st_size / 1024.0
            ts = datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            lines.append(f"| `{f.name}` | {kb:.1f} KB | {ts} |")
    else:
        lines.append("_Inbox is empty — all received Mira audits have been ingested._")

    lines.extend([
        "",
        "## 3. Mission Tracker (`03_ACTIVE_MISSIONS\\`)",
        "",
    ])
    if missions:
        lines.append("| Mission ID | Status | Commit | Outbox ZIP | Summary |")
        lines.append("|---|---|---|---|---|")
        for _, m in sorted(missions, key=lambda item: (item[1].get("project", ""), item[1].get("module", ""), -int(item[1].get("round", 0)))):
            mid = m.get("mission_id", "?")
            st = m.get("status", "?")
            commit = m.get("result_commit") or m.get("base_commit") or "—"
            out_zip = Path(m["to_mira_zip"]).name if m.get("to_mira_zip") else "—"
            summary = str(m.get("summary") or "").replace("|", "/")
            lines.append(f"| `{mid}` | **{st}** | `{commit}` | `{out_zip}` | {summary} |")
    else:
        lines.append("_No active missions recorded yet._")

    lines.extend([
        "",
        "## 4. Multi-Thread Lock Audit",
        "",
    ])
    if lock_errors:
        for err in lock_errors:
            lines.append(f"- **LOCK ALERT:** {err}")
    else:
        lines.append("- **PASS:** Zero active file-ownership or shared-file collisions across missions.")

    lines.append("")
    return "\n".join(lines)


def cmd_status() -> int:
    missions = load_missions()
    inbox_files = sorted(p.name for p in INBOX_DIR.iterdir() if p.is_file())
    outbox_files = sorted(p.name for p in OUTBOX_DIR.iterdir() if p.is_file())
    lock_errors = check_locks(missions)

    print(f"Audit Lane: {LANE_ROOT}")
    print(f"  01_FROM_MIRA_INBOX : {len(inbox_files)} file(s)" + (f" -> {', '.join(inbox_files)}" if inbox_files else " (empty)"))
    print(f"  02_TO_MIRA_OUTBOX  : {len(outbox_files)} file(s)" + (f" -> {', '.join(outbox_files)}" if outbox_files else " (empty)"))
    print(f"  03_ACTIVE_MISSIONS : {len(missions)} mission(s)")
    print("-" * 100)
    print(f"{'MISSION_ID':36s} {'STATUS':16s} {'COMMIT':10s} {'REPO'}")
    print("-" * 100)
    for _, m in missions:
        mid = str(m.get("mission_id", "?"))
        st = str(m.get("status", "?"))
        commit = str(m.get("result_commit") or m.get("base_commit") or "-")[:9]
        repo = str(m.get("repo_path") or "-")
        print(f"{mid:36s} {st:16s} {commit:10s} {repo}")
    print("-" * 100)
    if lock_errors:
        print(f"LOCK CHECK: {len(lock_errors)} issue(s)")
        for e in lock_errors:
            print(f"  ERROR: {e}")
        return 1
    print("LOCK CHECK: PASS (0 collisions)")
    return 0


def cmd_drive_plan() -> int:
    """Verify all outbox ZIPs, refresh BOARD.md, and print bare `gdrive` sync commands.

    Note: Antigravity injects Google Drive OAuth credentials ONLY when bare `gdrive` is
    invoked directly in the shell (not from a child Python subprocess).
    """
    if not DRIVE_MANIFEST_PATH.is_file():
        print(f"ERROR: Missing {DRIVE_MANIFEST_PATH}", file=sys.stderr)
        return 1
    dm = json.loads(DRIVE_MANIFEST_PATH.read_text(encoding="utf-8"))
    folders = dm["folders"]
    synced = dm.get("synced_files") or {}

    outbox_zips = sorted(p for p in OUTBOX_DIR.iterdir() if p.is_file() and p.suffix.lower() == ".zip")
    for zp in outbox_zips:
        errors, warnings, _ = verify_zip(zp)
        for w in warnings:
            print(f"  WARN  ({zp.name}): {w}")
        if errors:
            for e in errors:
                print(f"  BLOCKED ({zp.name}): {e}", file=sys.stderr)
            return 1

    missions = load_missions()
    BOARD_PATH.write_text(render_board(missions), encoding="utf-8")
    print(f"# Verified {len(outbox_zips)} outbox ZIP(s) and refreshed {BOARD_PATH}")
    print(f"# Google Drive root: {dm.get('root_url')}")
    for doc in (BOARD_PATH, PROTOCOL_PATH):
        prev = synced.get(doc.name)
        if prev and prev.get("id"):
            print(f"gdrive mutate update {prev['id']} {doc}")
        else:
            print(f"gdrive mutate upload {doc} --parent {folders['root']}")
    for zp in outbox_zips:
        key = f"02_TO_MIRA_OUTBOX/{zp.name}"
        prev = synced.get(key)
        if prev and prev.get("id"):
            print(f"gdrive mutate update {prev['id']} {zp}")
        else:
            print(f"gdrive mutate upload {zp} --parent {folders['02_TO_MIRA_OUTBOX']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Manage audit_lane Neon <-> Mira interchange.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Show inbox, outbox, missions, and lock check.")
    sub.add_parser("check-locks", help="Exit non-zero if any in_progress missions collide on files.")
    sub.add_parser("sync-board", help="Regenerate audit_lane\\BOARD.md.")
    sub.add_parser("drive-plan", help="Verify outbox ZIPs, refresh BOARD.md, and print bare gdrive sync commands.")
    p_vz = sub.add_parser("verify-zip", help="Verify naming, integrity, and zero path/secret leaks in a TO_MIRA ZIP.")
    p_vz.add_argument("zip_path", type=Path)

    p_cl = sub.add_parser("claim", help="Atomically claim a mission lock (status=in_progress) before editing files.")
    p_cl.add_argument("mission_id", help="Mission ID (<PROJECT>__<MODULE>__R<NN>[__<SLICE>]).")
    p_cl.add_argument("--seat", required=True, help="Seat name claiming the lock (e.g. neon, claude).")
    p_cl.add_argument("--owner-thread", default=None, help="Conversation/thread ID (defaults to --seat).")
    p_cl.add_argument("--repo", default=None, help="Repo-relative path from workspace root (required for new missions).")
    p_cl.add_argument("--files", nargs="*", default=[], help="Owned repo-relative file or directory paths.")
    p_cl.add_argument("--shared-files", nargs="*", default=[], help="Shared repo-relative paths needing serialization.")
    p_cl.add_argument("--branch", default=None, help="Git branch name (default: main).")
    p_cl.add_argument("--worktree", default=None, help="Isolated sibling git worktree path (relative to workspace root).")
    p_cl.add_argument("--summary", default=None, help="Short 1-line mission summary.")
    p_cl.add_argument("--base-commit", default=None, help="Starting git commit SHA.")
    p_cl.add_argument("--ttl-minutes", type=float, default=120.0, help="Stale-lock timeout in minutes (default: 120).")
    p_cl.add_argument("--force-stale", action="store_true", help="Override an abandoned lock older than --ttl-minutes.")
    p_cl.add_argument("--refresh", action="store_true", help="Allow the current owner seat/thread to refresh its own claim.")

    p_rl = sub.add_parser("release", help="Release an in_progress mission lock to ready_for_mira, awaiting_mira, intake, or closed.")
    p_rl.add_argument("mission_id")
    p_rl.add_argument("--status", default="ready_for_mira", choices=["intake", "ready_for_mira", "awaiting_mira", "closed"])
    p_rl.add_argument("--seat", default=None, help="Seat releasing the lock (verified against owner_seat unless --force).")
    p_rl.add_argument("--result-commit", default=None)
    p_rl.add_argument("--summary", default=None)
    p_rl.add_argument("--force", action="store_true", help="Release regardless of owner_seat.")

    p_wt = sub.add_parser("worktree-path", help="Print a same-depth sibling git worktree path preserving relative sibling imports.")
    p_wt.add_argument("repo_rel_path", help="Repo path relative to workspace root (e.g. projects/demo/sample-app).")
    p_wt.add_argument("seat", help="Seat name (e.g. claude, neon).")
    p_wt.add_argument("slug", help="Short task slug (e.g. r02-fixes).")

    args = ap.parse_args()
    ensure_dirs()

    if args.cmd == "status":
        return cmd_status()
    if args.cmd == "check-locks":
        errors = check_locks(load_missions())
        if errors:
            for e in errors:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print("OK: 0 active lock collisions.")
        return 0
    if args.cmd == "sync-board":
        missions = load_missions()
        BOARD_PATH.write_text(render_board(missions), encoding="utf-8")
        print(f"Synced {BOARD_PATH} ({len(missions)} mission(s)).")
        return 0
    if args.cmd == "drive-plan":
        return cmd_drive_plan()
    if args.cmd == "claim":
        return cmd_claim(
            mission_id=args.mission_id,
            seat=args.seat,
            owner_thread=args.owner_thread,
            repo_path=args.repo,
            owned_files=args.files,
            shared_files=args.shared_files,
            git_branch=args.branch,
            git_worktree=args.worktree,
            summary=args.summary,
            base_commit=args.base_commit,
            ttl_minutes=args.ttl_minutes,
            force_stale=args.force_stale,
            refresh=args.refresh,
        )
    if args.cmd == "release":
        return cmd_release(
            mission_id=args.mission_id,
            status=args.status,
            seat=args.seat,
            result_commit=args.result_commit,
            summary=args.summary,
            force=args.force,
        )
    if args.cmd == "worktree-path":
        repo_abs, wt_abs, branch = compute_sibling_worktree(args.repo_rel_path, args.seat, args.slug)
        wt_rel = wt_abs.relative_to(ROOT).as_posix()
        print(f"Repo     : {repo_abs}")
        print(f"Worktree : {wt_abs}  (rel: {wt_rel})")
        print(f"Branch   : {branch}")
        print(f"Create   : git -C \"{repo_abs}\" worktree add \"{wt_abs}\" -b {branch}")
        print(f"Cleanup  : git -C \"{repo_abs}\" worktree remove \"{wt_abs}\"")
        return 0
    if args.cmd == "verify-zip":
        errors, warnings, info = verify_zip(args.zip_path.resolve())
        print(f"ZIP: {info['path']}")
        print(f"  Files : {info['files']} | Size: {info['size_bytes'] / 1024.0:.1f} KB | SHA-256: {info['sha256']}")
        for w in warnings:
            print(f"  WARN  : {w}")
        for e in errors:
            print(f"  ERROR : {e}", file=sys.stderr)
        if errors:
            return 1
        print("  VERIFY: PASS")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
