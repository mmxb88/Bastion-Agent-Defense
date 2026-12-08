# V84 — endpoint observation source preview

V84 adds a read-only Windows process inventory, instance creation-time query,
bounded periodic snapshot changes, observation-time behavior review, IPv4/IPv6
TCP inventory, conservative identity-bracketed TCP association, and combined
endpoint review with scoped authenticated security telemetry.

## Qualified scope

- [Native targeted suite](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47987784609):
  88 passed, zero skips/errors, Windows Server 2025 AMD64 CPython 3.12.10.
  Includes 13 existing telemetry tests and 75 V84 tests. Native fixtures use
  controlled processes and local loopback sockets, with synthetic signed
  security events. Exact 24 source/test blobs checked.
- [Integrated Linux regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/47988191263):
  919 discovered, 869 passed, 50 Windows/SCM skips, zero failures/errors.
  Exact 39 blobs checked, native Tk display verified.
- The integrated branch adds exactly 21 production/test files to published
  V83 main ebf4366ae692261dd2c5a9dfec7fe282defb3eb9; no existing production
  or test file changed. Native targeted qualification was performed on the
  original candidate with the same V84 blobs and pinned telemetry dependencies.

## Limits

Observation only. Snapshot polling misses short-lived processes and connections.
PID and creation FILETIME are observational instance identifiers, not authorization.
TCP associations are candidates: stale rows and non-atomic snapshots preclude
proven ownership, direction or attribution. TCP only; no UDP, traffic volumes,
payloads, actual authentication log collection, external traffic qualification
or system-wide interception. EndpointReview monitors one explicitly selected
instance and one address family for TCP, alongside asset-level process/security
signals. Trusted owner must poll exclusively and periodically; synchronous native
queries have no demonstrated hard cancellation deadline. No automatic enforcement.
Synthetic workload characterization: routine 0/19 review, unusual 20/20 review,
benign busy 20/20 review. Not field precision/recall; high volume alone is not
malicious. Visibility faults require explicit new session, and priority is not
a proof of malicious activity. Security priority after process-side faults is
not comprehensively qualified. No persistent endpoint review service or installer,
no full Windows regression, no ARTEX or real attack efficacy demonstrated.

Earlier TCP native fixture failure (run 47986968220) was resolved by waiting for
a distinct real clock tick without changing production code or weakening duplicate
rejection. Corrected run 47987340898 passed 80/80. Codex review of V83 PR #2 was
unable to complete due to usage quota; do not represent as approved. V84 source
publication does not change the existing package version or license.

## Evidence

[Integrated full regression](../evidence/v84-integrated-ci.txt) ·
[Native endpoint review](../evidence/v84-endpoint-ci.txt) ·
[TCP behavior](../evidence/v84-tcp-behavior-ci.txt) ·
[TCP association](../evidence/v84-association-ci.txt) ·
[TCP inventory](../evidence/v84-tcp-ci.txt) ·
[Timestamped review](../evidence/v84-timestamp-ci.txt) ·
[Synthetic calibration](../evidence/v84-calibration-local.txt) ·
[Earlier review](../evidence/v84-review-ci.txt)
