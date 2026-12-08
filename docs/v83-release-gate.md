# V83 — active runtime and monitored core source preview

## Scope

V83 adds opt-in application admission health enforcement and periodic health monitoring.
The encrypted Linux sample exposes an explicit `serve-active` entry point on loopback.
The dedicated Windows SCM lab exposes an explicit `--monitored` remote-required profile.
The latter periodically verifies existing persistent state and its authenticated
administrative witness, then stops with failure on uncertainty rather than publishing
a clean checkpoint. Read-only containment observation preserves database bytes and
retains clock continuity within the admitted lease.

## Qualification matrix

| Check | Run | Result |
|---|---|---|
| Initial HTTP admission | [47972131277](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47972131277) | 16/16 passed; subsequent revisions retested |
| Periodic monitor | [47973452068](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47973452068) | 21/21 passed |
| Encrypted Linux subprocess | [47973880636](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47973880636) | 33/33 passed, including legacy compatibility |
| Portable monitored SCM contract | [47974896896](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47974896896) | 19/19 passed on Linux, not native SCM |
| Native monitored SCM and durable containment | [47977380960](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47977380960) | 20 containment tests and 1 actual SCM test passed on Windows Server 2025 |
| Final full Linux regression | [47980472660](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47980472660) | 803 passed, 41 Windows/SCM skips, zero failures/errors |

Earlier failures are retained in the evidence: initial workflow hash transcription,
then native post-outage byte comparison failed because the operational containment
check updates persisted time and expiry state. The latter was corrected in production
code, not by weakening the native assertion. The final native test verifies signed
idle TLS reads, autonomous failed stop, unchanged protected bytes and generation,
released lock and service removal.

The initial full Linux regression (47979700151) failed on a 15-second legacy
service shutdown timeout. Cooperative SIGINT handling was added without increasing
the timeout; a new partial-request shutdown case and the complete rerun passed.
The original timeout's exact causal mechanism was not independently reproduced.

## Boundaries and failure semantics

- Trusted upstream authentication and explicit profile selection remain mandatory.
  Active admission covers only integrated application routes, not every host process.
- A concurrent or blocked health sample causes new admissions to be refused.
  A health check cannot cancel previously admitted work or safely kill a stuck thread.
  Polling is periodic, not instantaneous; loss of availability can deny legitimate use.
- Linux active sample rejects plaintext credentials; it does not add remote witness
  support. Windows monitored SCM verifies the existing synthetic core; it does not
  run the Linux HTTP worker or intercept system calls.
- The Windows nominal idle wait is 30 seconds plus verification time. There is no
  demonstrated absolute deadline for all I/O or an independent watchdog.
- Read-only containment observation is not a new authorization path; it does not
  advance the persisted time floor or purge expired decisions. Its clock continuity
  is per admitted lease, not a restart-resistant clock.
- The remote administrative witness is authenticated over actual loopback TLS, not
  independently hosted on a separate physical machine. Existing V82 trust and
  rollback limitations remain.
- No production installer, Windows desktop qualification, endpoint process sensing,
  network containment, automatic attribution, or measured ARTEX efficacy.
- A source milestone only: preserve existing package metadata and licensing.

## Evidence

- [Initial gate](../evidence/v83-active-ci.txt)
- [Monitor](../evidence/v83-monitor-ci.txt)
- [Linux persistent active service](../evidence/v83-local-ci.txt)
- [Portable core contract](../evidence/v83-monitored-core-ci.txt)
- [Native SCM](../evidence/v83-scm-ci.txt)
- [Full Linux regression](../evidence/v83-portable-ci.txt)

The full regression has been inspected and the source preview is eligible for
publication. Preserve main-branch commercial and citation documentation; keep
temporary qualification workflows outside the release tree.
