# Local workload controls

The [workspace review tools](workspace/README.md) coordinate file claims on one host and check a Git revision for material covered by the owner's publication policy. The repository contains the protocol and synthetic examples. Keep your actual policy, missions and receipts in your own workspace.

Three standard-library Python tools for bounded local experiments. The source includes a SQLite accounting ledger, a resource admission policy, and a child-process runner for trusted Python fixtures.

**Mission budget.** `MissionLedger` stores limits and work reservations in an operator-supplied local SQLite file. Open a session, reserve time before a request, finish the request with its outcome, then end the session. A process restart leaves unresolved work for explicit reconciliation. Labels and any details supplied by the caller are stored in that database. Give it a path in private runtime storage.

**Resource admission.** `ResourceGovernor` returns a resource decision and suggested settings on request. It can read Linux memory information and optional WSL GPU telemetry, or use a sampler supplied by the caller. The thresholds are example settings and should be calibrated for the machine and model.

**Trusted fixture worker.** `python_worker.py` consumes a JSON request on stdin and runs its named Python source modules in a restricted language subset. Run it as a separate process because it installs a process-wide CPython audit hook. For untrusted workloads the operator must provide OS-enforced isolation, a time limit and a memory limit. A local arithmetic example:

```sh
printf '%s\n' '{"mode":"run","sources":{"example":"print(2 + 3)"},"entry":"example"}' | python -I -B python_worker.py
```

Run the synthetic examples with `python -B -m unittest -v test_controls`. The tests use a temporary ledger and injected resource samples without contacting a provider or reading device telemetry.

Copyright 2026 Colin N. Kupitz. [Apache License 2.0](LICENSE).
