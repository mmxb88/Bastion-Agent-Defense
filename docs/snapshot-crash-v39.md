# v0.39.0-alpha — deterministic snapshot interruption qualification

Five tests use an owned child interpreter and temporary real SQLite databases. Test-only instrumentation pauses the child at SQLite COMMIT trace callbacks (before execution of COMMIT), or after the data commit / anchor commit, before returning to the publication caller. The parent waits for a phase-specific marker and forcibly terminates the child. No production code was modified.

Results: before data COMMIT, the prior generation remains and publication can resume. After data COMMIT but before anchor advancement, or before anchor COMMIT, both snapshot rows remain; recovery can read the prior authenticated generation, while strict startup and publication reject the unresolved pending row. After anchor COMMIT, the newly anchored generation restores. An interrupted first publication cannot silently bootstrap even with allow_empty=True. Pending evidence is preserved. These tests do not automatically reconcile it.

This qualifies process termination at selected boundaries on the tested Ubuntu runner, not physical power loss, interruption inside disk fsync, arbitrary hardware failures, multi-host atomicity or adversarial compromise of both stores. The pre-COMMIT marker is not a claim that COMMIT itself had started writing. The lab uses synthetic identities and credentials, no external targets. No ARTEX-specific effectiveness is demonstrated.

Reproduce from repository root: python3 -W error -m unittest discover -s tests -p test_snapshot_crash.py -v. Full candidate a2f09ade3984b774341fdb2534ed6b1a3103e093: 428 tests passed. Next: explicit authenticated operator reconciliation and independent process supervision, then behavioral evaluation with labeled scenarios.
