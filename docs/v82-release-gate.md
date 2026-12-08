# V82 release gate — remote-required administrative witness preview

V82 extends the V81 offline lab. It is not a general production endpoint
security agent or a fully independent remote deployment.

| Scope | Qualification | State |
|---|---|---|
| Signed requests/responses, monotonic storage, loopback TLS | 47957826233 | Passed |
| Actual persistent Linux sample administration and coordinated local rollback | 47958302710 | Passed, explicit remote profile |
| Native Windows core lease, failure to admit and uncertain stop | 47965143405 and 47961289629 | Passed across corrected fixture and previous three tests |
| DPAPI client purpose binding, pinned witness, real TLS profile | 47966119236 | Passed in isolated runner identity |
| Actual SCM service under dedicated virtual account | 47967380977 | Passed: eight authenticated TLS reads, clean cycle, outage refusal with unchanged files |
| Full Linux regression including Linux witness launcher | 47967258186 | Passed: 778 executed successfully, 40 Windows-only skips |
| Independent physical machines | Not qualified | Open |
| Active endpoint protection, desktop Windows, ARTEX efficacy | Not qualified | Open |

## Trust boundary

The remote-required entry point must be selected by trusted configuration
outside rollbackable local state. The legacy local-only profile remains
available and does not enforce remote agreement. The witness must retain an
authentic current checkpoint and distinct private signing key. Restoring both
the witness database and local state across restarts defeats this single-witness
model; privileged/owner interference is out of scope.

The witness binds only the administrative audit checkpoint, not every
possible local file or every runtime event. It does not independently
attest endpoint health, and an idle service checks the witness at admission
and shutdown, not continuously. The reference listener is loopback only;
there is no internet-facing deployment, independent-host qualification,
automated certificate rotation, robust global request deadline, or production
installer. A lost acknowledgment may leave the remote state ahead of local
state. No automatic recovery or reset is allowed.

## Evidence

- [Initial integration](../evidence/v82-integration-ci.txt)
- [Persistent sample administration](../evidence/v82-admin-ci.txt)
- [Native core lease](../evidence/v82-native-ci.txt)
- [Native DPAPI and TLS profile](../evidence/v82-profile-ci.txt)
- [Actual SCM remote host](../evidence/v82-scm-ci.txt)
- [Full Linux regression](../evidence/v82-portable-ci.txt)

## Publication policy

The current SCM and Linux regression results have been inspected and pass.
The qualified scope is eligible for a restricted source preview. Keep one-off qualification workflows on the
candidate branch. Retain the current main-branch documentation and security
policy (including changes after V81). Do not force-update main or change the
license, package version or external distribution as part of this gate.
