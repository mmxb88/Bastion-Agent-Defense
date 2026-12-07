# V0.77 — persistent synthetic Windows evidence lab

Native Windows diagnostic with persistent synthetic records. Install the reviewed package in a virtual environment. Choose a new directory under a trusted private parent. Use separate dedicated processes:

```powershell
bastion-windows-evidence init .\evidence-lab
bastion-windows-evidence append .\evidence-lab
bastion-windows-evidence verify .\evidence-lab
```

The lab creates an inheritable protected root DACL, uses the V76 process-local default-owner adjustment, and restores the original owner on exit. It uses a bounded encrypted credential vault, the existing rotating encrypted context journal and two authenticated checkpoints, and a cooperative Windows byte-range lock. The closed-state file inventory must match exactly. Every expected file must have the restrictive inherited DACL and current user owner. Unexpected files, including residual SQLite sidecars, cause refusal instead of automatic recovery. Wrong passphrase and repeated init were tested to leave the state unchanged. The append command generates a signed synthetic context claim and checks its acceptance through ContextVerifier before retaining it; it is not evidence of an actual attack.

Qualification: native Windows Server 2025 AMD64 / CPython 3.12.10; 21 selected tests (7 new and 14 existing) passed. Installed executable independently performed init, append and verify outside the checkout and reported 0, 1 and 1 records. A separate process recovered two retained records in the unit tests.

Limitations: trusted parent path and cooperative single writer are required; path checks are not handle-based or race-free. The closed-state check is not continuous monitoring of every live SQLite sidecar. This is not proof against a hostile owner, administrators, SYSTEM, coordinated rollback of every local store or sudden physical power loss. The lab deliberately refuses residual files and does not implement crash repair. No real Windows service, persistent HTTP service, production data, Windows 10/11 qualification, Linux full regression or ARTEX efficacy is established. General persistent Windows service remains disabled.
