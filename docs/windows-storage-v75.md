# V0.75 — Windows storage qualification lab

Run the installed `bastion-windows-storage-check` command on native Windows. It creates only a synthetic temporary directory and database. The root is created with CreateDirectoryW and an explicit protected security descriptor (current owner and SYSTEM, inheritable full-control rules). Existing directories are refused. The lab checks the root and the actual inherited DACL on the database, rollback journal, WAL and shared memory file while SQLite is active, then verifies rollback and committed-data reopen. It rejects widened root and child DACLs. SQLite temporary storage is set to MEMORY in the lab.

Qualification on Windows Server 2025 AMD64 / CPython 3.12.10 confirmed the strict inherited DACL on all four files. Important negative finding: none of the four files had an owner SID matching the current identity of the runner. The owner comparison is diagnostic, not an admission condition in this lab. The actual different owner SID was not recorded. Do not interpret DACL agreement as proof of owner isolation. Persistent Windows service remains explicitly unsupported; no changes to existing runtime policy. No distinct-account effective access test, safe persistent tree admission, race-free handles, power-loss durability, or Windows 10/11 qualification. The caller must trust the parent path. No actual credentials or system settings are modified. No real ARTEX efficacy established.

References:
https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights
https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-createdirectoryw
https://www.sqlite.org/tempfiles.html
