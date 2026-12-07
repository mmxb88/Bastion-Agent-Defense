# V0.73 — native Windows core qualification

The Windows diagnostic is an experimental, disposable check, not a persistent Windows service. From a trusted checkout, use native CPython (3.12.10 AMD64 qualified) and an activated virtual environment:

```powershell
python -m pip install .
bastion-windows-check
```

The command uses temporary synthetic data only. It tests a one-byte msvcrt nonblocking lock held by the parent while a separate child attempts acquisition, then verifies acquisition after release. It runs the existing schema-6 loopback demo, including HTTP 200 for the allowed token, 403 for contained, unauthenticated and spoofed identities, one authenticated encrypted evidence record, matching primary/witness checkpoints, healthy context and clean shutdown. The report explicitly states acl_qualified=false and persistent_service=unsupported. This is a diagnostic of the primitive, not a security boundary or a production lock implementation. It does not inspect or modify system ACLs.

Qualification used a native Windows Server 2025 AMD64 hosted runner with Python 3.12.10, SQLite 3.49.1 and cryptography 46.0.4. 87/87 selected tests passed, covering the Windows diagnostic, ephemeral demo, checkpoint store, durable containment, context cipher, witnessed context, snapshot store, runtime, signed context and credential vault codec. The installed console executable ran separately outside the checkout, with pip check successful. No skipped tests in this selected suite. No POSIX-only test was included in the claim.

Windows persistent provisioning remains intentionally refused, including when supplied a valid passphrase. Owner/DACL validation, inherited permissions, reparse-point defenses, safe persistent locking, crash-durable file replacement, Windows Service Control Manager integration and Windows GUI qualification are not established. The temporary storage inherits the environment's filesystem permissions; do not place real secrets in the diagnostic. Windows Server 2025 qualification is not independent proof for Windows 10/11 or other architectures. Existing Linux runtime modules were not modified; Linux regressions were not rerun. No external deployment, no real ARTEX efficacy established.
