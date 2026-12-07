# V81 release gate — evidence status, 2026-12-07

Scope: experimental offline Windows SCM host, not active monitoring or a
production installer. The V80 main baseline is
4c2931c3d6fe330a5df028fa156c17a0c4b54806.
Keep the candidate separate until remaining native results are inspected.

| Admission contract | Evidence | Status |
|---|---|---|
| Real SCM start/stop/restart | 47925744127, 47926834260 | Passed |
| DPAPI under dedicated service SID | 47926834260 | Passed |
| Distinct non-admin virtual account denied all 13 files | 47928596016 | Passed within virtual-account scope |
| Closed-state ACL and file ownership | 47926834260 | Passed |
| SQLite live DB/journal/WAL/SHM ownership in synthetic isolated DB | 47935922468 | Passed for isolated synthetic DB under actual service SID |
| Wrong service binding, missing admin witness, residual sidecar | 47927507172 | Passed through actual core admission under service SID |
| Missing credential and authenticated divergent witness | 47940834182 | Passed through core admission under SCM SID; actual SCM missing-secret status pending in 47942251298; actual SCM divergent witness status open |
| Exclusive cooperative writer | 47924055709 | Passed in native diagnostic process; combined SCM lock contention pending in 47942251298 |
| Stop and authenticated publication | 47926834260 | Passed for idle offline core |
| Stop during active application work | No active runtime in SCM host | Not implemented / open |
| Abrupt service termination and restart | 47932999743 | Passed for idle admitted host |
| Temporary SCM registration removal | 47932999743 | Passed |
| Windows 10/11 desktop | Not tested | Open |
| Full Linux regression | 47941962971 | 720 passed, 37 Windows-only skips, no failures/errors |

## Evidence

- [DPAPI and SCM component report](../evidence/v81-native-components.txt)
- [Combined host report](../evidence/v81-combined-ci.txt)
- [Refusal report](../evidence/v81-refusals-ci.txt)
- [Independent identity report](../evidence/v81-independent-denial-ci.txt)
- [Interruption report](../evidence/v81-interruption-ci.txt)
- [SQLite sidecar report](../evidence/v81-sidecars-ci.txt)
- [Extended refusal report](../evidence/v81-extended-refusals-ci.txt)
- [Full portable regression report](../evidence/v81-portable-ci.txt)

## Decisions

The original admission contract remains in force. Do not equate a qualified
offline host with a fully qualified active defensive Windows service.
No continuous live SQLite inspection, real telemetry/listener, multi-node
witness, proof against privileged or owner-level interference, or ARTEX
efficacy is implied by these results. The trusted-parent and cooperative
writer assumptions remain.

The candidate's full portable regression passed at 7045831496e784b9934fd4c7af93f093eb03450e.
Inspect the latest native result, then qualify the outstanding offline admission gates
and keep the active-runtime gate visible. Any publication of a restricted
offline preview must explicitly document the remaining scope.
