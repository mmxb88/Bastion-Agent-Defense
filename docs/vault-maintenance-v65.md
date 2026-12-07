# V0.65 — offline vault maintenance

Install from the repository in an activated virtual environment. Stop the local service before running either command:

```sh
bastion-local migrate ./private-state
bastion-local rekey ./private-state
bastion-local verify ./private-state
```

migrate requires an existing legacy plaintext credential file and a new strong passphrase. rekey requires the existing and new passphrases, which must differ. Interactive input uses non-echoing getpass with confirmation for the new passphrase. For automation the explicitly selected --passphrase-stdin accepts one newline-terminated secret for migrate, or two lines (old then new) for rekey, from a trusted pipe. Do not place actual passphrases in command arguments, source, shell history or logs. The CLI tests exercise pipe input, not a real terminal.

Both commands use the existing exclusive local state lock, validate the authenticated configuration, snapshot and witnessed context journal before changing credentials, then write an encrypted owner-only staging file and verify exact decrypted payload equality. The staging file is fsynced; replacement uses os.replace and directory fsync. Migration makes the encrypted directory entry durable before removing the plaintext filename. Existing service keys, tokens, checkpoints and history are not rotated or rewritten. Normal startup refuses pending maintenance and ambiguous credential files.

An interruption before replacement can be resumed using the same command and corresponding passphrases, provided the staged payload validates and matches exactly. Migration interrupted after replacement but before removal can be resumed only after decrypting and comparing the new vault to the legacy file. Invalid or mismatching staging files are not overwritten automatically. If replacement and removal already finished, verify using the new passphrase; do not initialize again. Back up the complete private state securely before maintenance; no automatic repair or password recovery is provided. Unlinking the legacy file does not securely erase old disk blocks, backups or snapshots. Rekey does not revoke old copies of the credentials encrypted under the old passphrase. The process and owner directory remain trusted. Fault-injection tests simulate selected exceptions before rename and unlink, not actual power loss or arbitrary crash timing. No claim of complete crash-proof transactions.

Qualification: nine new maintenance tests and 21 targeted regression tests passed on Linux with Python 3.14.4. In the migration and rekey tests every non-credential state file remains byte-identical and the authenticated evidence remains readable. No full suite rerun, external deployment, Windows qualification, production readiness or real ARTEX efficacy established.
