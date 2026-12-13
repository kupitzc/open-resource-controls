# Workspace review and release checks

`audit_lane.py` is the portable edition of a single-host mission coordinator. Point `HZM_ROOT` at a workspace you control. Run `python audit_lane.py status` for its board, `claim --help` to reserve a mission, or `verify-zip --help` to inspect a handoff packet. Writers check their requested files for overlap under a shared kernel lock. Private mission records and cloud folder mappings belong to the operator. The optional Drive plan prints proposed commands. It does not upload anything.

`repo_guard.py` implements the publication check using a separate operator policy. Copy `example-policy.json` outside the candidate checkout. Run `python repo_guard.py <checkout> <policy-copy>` to inspect the committed Git history reachable from HEAD. A path that was removed from the latest revision can still fail the check. The tool reports matching filenames without printing the matching content.

The policy can pin an exact `approved_commit`, an exact `allowed_remote` push URL, and a `tree_sha256` from a separately trusted review. The tree digest hashes the raw Git path, a zero byte, its ASCII mode, a zero byte, and the 32-byte SHA-256 of each blob in recursive Git tree order. The sample rules illustrate how to exclude account state and keys. Review rights, private details and binary assets separately. Credentials, personal match patterns, historical records and commercial exceptions are local policy data.

Run `python -B -m unittest discover -s workspace -p "test_*.py"` from the repository root for the local fixture checks.
