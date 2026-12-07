# V81 Windows service admission contract (design, not implemented)

Base: V79 published at 16b33051c9e52db37704b3987ac19edb6475b420.
V80 administrative qualification is a separate prerequisite.

## Scope and identity

The first SCM milestone is a disposable native Windows service lifecycle
qualification, not a public listener, not a production installer. Never run
as LocalSystem just to make ACL checks pass. Use a dedicated least-privilege
service identity and provision a new state directory for that identity.
The existing closed-state Windows ACL profile and trusted-parent requirement
must remain enforced; do not silently migrate existing lab state.
No passwords in command arguments, service ImagePath, logs or environment.
A service-safe noninteractive secret provider is a separate admission gate;
do not use interactive getpass or stdin in SCM mode. Never persist cleartext
credentials as a workaround. No blanket change of host policy.

## Lifecycle

- SCM START_PENDING: validate identity, acquire exclusive state lock,
  validate storage and vault, restore anchored history, verify witnesses,
  check admin evidence and runtime policy before reporting RUNNING.
- RUNNING: no unrestricted network listener; expose only explicitly
  authenticated local interface when its Windows security is qualified.
  Stop admission on degraded runtime health or evidence uncertainty.
- STOP_PENDING: reject new work first; signal cooperative shutdown.
  Runtime.close() drains queue and stops backup worker with bounded waits;
  it does not guarantee a final checkpoint. Require successful drain and
  final authenticated snapshot before declaring clean stop.
- STOPPED: release state lock; nonzero service exit on uncertain state.
  A second start must verify all retained evidence, not silently reset.
  Do not install automatic restart on persistent corruption.

The existing user_as_default_owner() changes the process token owner and
is documented for isolated diagnostic processes. Do not assume it is safe
in a multithreaded SCM host. Qualify service identity and native ownership
before introducing workers; prefer an isolated worker with verified
ownership. Current path-based checks are not race-free, and live SQLite
sidecar monitoring remains a separate gate.

## Required evidence before publication

1. SCM start/stop/restart and actual service status on native Windows.
2. Dedicated identity, non-admin ordinary account denied state access,
   correct file ownership and restrictive DACL on all live SQLite file types.
3. Wrong/missing credential, missing or divergent witness and residual
   sidecar: refusal before RUNNING, no destructive reset.
4. Concurrent start or lab operation: state lock rejects second writer.
5. Stop during work: bounded stop, no false clean-stop claim on failure.
6. Abrupt termination: retain state; next start either verifies and
   resumes or refuses without repair or deletion.
7. Service registration and cleanup in a disposable test machine only;
   no real deployment or changes to user machine.
8. Linux regression for any changed shared components; no claim of
   Windows 10/11 qualification from Windows Server alone.

Do not present V81 as implemented until actual SCM lifecycle evidence exists.
Remote witnesses and coordinated rollback resilience are not covered here.
