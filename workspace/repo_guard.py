"""Inspect committed source against an operator's release policy without executing it."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])


def inspect(repo: Path, policy: dict, revision: str = "HEAD") -> list[str]:
    commit = git(repo, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}").strip().decode()
    if "approved_commit" in policy and policy["approved_commit"] != commit:
        return ["Revision differs from the release receipt"]
    forbidden_paths = [re.compile(pattern, re.IGNORECASE) for pattern in policy["forbidden_paths"]]
    forbidden_text = [re.compile(pattern) for pattern in policy["forbidden_text"]]
    max_bytes = policy["max_blob_bytes"]
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_blob_bytes must be a positive integer")
    findings = set()
    inspected = set()
    results = {}
    limit = policy.get("allowed_remote")
    if limit is not None:
        try:
            urls = git(repo, "remote", "get-url", "--push", "--all", "origin").decode().splitlines()
        except subprocess.CalledProcessError:
            urls = []
        if urls != [limit]:
            findings.add("Push destination differs from the release receipt")
    fingerprint = hashlib.sha256()
    for sha in git(repo, "rev-list", commit).decode().splitlines():
        for entry in git(repo, "ls-tree", "-rz", sha).split(b"\0"):
            if not entry:
                continue
            info, raw = entry.split(b"\t", 1)
            mode, kind, oid = info.decode("ascii").split()
            name = raw.decode("utf-8")
            if (name, mode, oid) in inspected and sha != commit:
                continue
            inspected.add((name, mode, oid))
            if any(rule.search(name) for rule in forbidden_paths):
                findings.add("Restricted path in revision history: " + name)
            if kind != "blob" or mode not in {"100644", "100755"}:
                findings.add("Needs separate review of linked content: " + name)
                continue
            if oid not in results:
                if int(git(repo, "cat-file", "-s", oid)) > max_bytes:
                    results[oid] = ("Exceeds review size limit", b"")
                else:
                    data = git(repo, "cat-file", "blob", oid)
                    matched = any(rule.search(data.decode("utf-8", errors="replace")) for rule in forbidden_text)
                    results[oid] = ("Restricted content" if matched else "", hashlib.sha256(data).digest())
            issue, digest = results[oid]
            if issue:
                findings.add(f"{issue}: {name}")
            if sha == commit:
                fingerprint.update(raw + b"\0" + mode.encode("ascii") + b"\0" + digest)
    if "tree_sha256" in policy and fingerprint.hexdigest() != policy["tree_sha256"]:
        findings.add("File bytes or modes differ from the release receipt")
    return sorted(findings)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("policy", type=Path, help="Trusted operator JSON file")
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    if args.policy.resolve().is_relative_to(args.repo.resolve()):
        parser.error("Keep the trusted policy outside the repository being released")
    policy = json.loads(args.policy.read_text(encoding="utf-8"))
    problems = inspect(args.repo, policy, args.revision)
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("PASS: committed history matched the supplied file, content and receipt checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
