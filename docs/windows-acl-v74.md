# V0.74 — native Windows ACL diagnostics

This is a disposable compatibility diagnostic, not a persistent-state admission policy. Install the reviewed package under native Windows CPython and run:

```powershell
bastion-windows-acl-check
```

The command creates synthetic files inside a temporary directory. It explicitly constructs a protected DACL permitting only the current identity (owner) and SYSTEM with full control, checks that the owner and exact rules match, and rejects inherited or additional rules. It rejects multiple hard links and a real directory junction. No system-wide ACLs or actual credentials are modified. The native Windows PowerShell 5.1 process uses direct .NET file and directory security descriptor APIs; module lookup is isolated from the parent PowerShell 7 environment. No new Python dependency.

Qualification on Windows Server 2025 AMD64, CPython 3.12.10: 7 selected tests passed, including 4 new tests and 3 existing Windows diagnostic tests. The installed executable separately verified the temporary ACL scenario outside the checkout. Two earlier attempts failed in ACL provisioning and module loading; the final implementation preserves the strict profile.

The diagnostic assumes a trusted parent directory and current operator. It checks individual path shapes and descriptors, not a race-free handle-based admission of an entire persistent tree. It does not establish protection from administrators, privileged processes, access via an already opened handle, malicious ancestor replacement, or actual access denial under a separate Windows account. It does not qualify secure initial creation of sensitive files, crash recovery, the SQLite side-file lifecycle, or inheritance across the full state tree. The temporary diagnostic does not store real secrets. Persistent Windows initialization remains deliberately refused. Windows 10/11, service manager, Windows GUI, complete regression, production deployment and real ARTEX efficacy are not qualified.
