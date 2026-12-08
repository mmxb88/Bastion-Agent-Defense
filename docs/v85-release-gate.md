# V85 — controlled endpoint defense source candidate

Status: targeted Windows qualification and full Linux regression passed;
full Windows regression must be inspected before publication. This document is not a release approval.

## Qualified targeted scope

- [Final targeted Windows qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48001818272):
  136 passed, zero skips, 79.976s, Windows Server 2025 AMD64.
  Final code qualified at e982e8e9684656709c441e0be91bbb23354ec68e.
- Eight new production modules and two modified production modules;
  eleven new test modules and two modified test modules relative to V84.
- Signed, exact-scope operator approvals; temporary admission restrictions
  in a fixed loopback TCP connector and a disposable owned Windows Job Object.
  Native process membership and restriction readback; optional idle monitor.
  Coordinated facade checks before and after controlled operations.
- Read-only local Windows Security event IDs 4624 and 4625, metadata only.
  Bounded snapshot analysis and continuity checks; combined process, TCP and
  authentication review. Signed security telemetry remains a distinct source.
- Separate non-suppressive triage; sixteen synthetic defensive scenarios.
- Optional poll-driven authenticated alert-summary journal with local and
  HTTPS-witnessed profiles, no fallback after observed uncertainty.
  Five owned-child process termination boundaries; signed loopback TLS
  rollback, outage and acknowledgment-loss qualification.

## Full regression gate

[Exact candidate Linux and Windows discovery](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48002629783),
commit c5485a04db2d37ffbda71c3ff9496b672ed134cd. Both jobs pin all 23
changed source/test blobs. Linux: 1018 discovered, 943 passed, 75 native
Windows/SCM skips, zero failures/errors, 126.620s; Tk display verified.
Windows: pending. Inspect remaining failures, errors and skip reasons. No publication until relevant failures are resolved on the final
source tree. Preserve failure evidence and do not weaken assertions merely
to pass. Do not merge temporary qualification workflows into main.

## Limits

The process restriction applies only to a controlled owned worker and
the network restriction only to the dedicated connector; no arbitrary PID,
global firewall, existing-socket recall or automatic response. Post-operation
verification cannot undo an operation already performed. Job approvals and
connector state are volatile. Windows observations are sampled, not complete,
and co-occurrence is not attribution. Authentication snapshots can lose
records. Triage and synthetic fixtures do not establish field precision,
recall or efficacy against ARTEX.

Evidence retention stores aggregate summaries, not a lossless event history,
and is synchronous with the caller's poll. Audit chain authentication does
not encrypt SQLite data. Distinct local databases do not constitute independent
trust domains. The HTTPS reference witness is loopback-only; a separately
administered host, network-scale performance and certificate rotation remain
unqualified. A complete coordinated rollback including the witness can evade
fresh-process verification. No automatic reconciliation or reset. Native
queries and HTTPS exchanges lack a demonstrated overall hard deadline.
No permanent endpoint observation SCM integration or production installer.

## Evidence

- [Full Linux regression](../evidence/v85-full-linux-ci.txt)
- [Coordinated integrity](../evidence/v85-coordinated-integrity-ci.txt)
- [Authentication integration](../evidence/v85-integrated-authentication-ci.txt)
- [Triage](../evidence/v85-triage-ci.txt)
- [Automatic journal](../evidence/v85-automatic-endpoint-journal-ci.txt)
- [Witness](../evidence/v85-witnessed-endpoint-ci.txt)
- [Crash boundaries](../evidence/v85-endpoint-crash-ci.txt)
- [HTTPS](../evidence/v85-https-endpoint-ci.txt)
- [HTTPS interruption](../evidence/v85-https-interruption-ci.txt)

Preserve main documentation, license and package metadata. V85 is a source
candidate, not a claim of production endpoint protection.
