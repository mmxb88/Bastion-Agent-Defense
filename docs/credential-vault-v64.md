# V0.64 — encrypted local credentials

New local sample states use credentials.vault by default. The versioned envelope encrypts the complete credential JSON with AES-256-GCM, a random 96-bit nonce and a 128-bit salt. Scrypt derives a 256-bit encryption key with fixed parameters N=131072, r=8, p=1 (approximately 128 MiB KDF memory). The version header and salt are authenticated as additional data; envelope length is bounded. The caller supplies a passphrase of 16–1024 bytes; choose a strong unique passphrase rather than relying on the minimum length.

Install from the repository in an activated virtual environment: python -m pip install . Then use:

```sh
bastion-local init ./private-state
bastion-local exercise ./private-state
bastion-local verify ./private-state
bastion-local serve ./private-state
```

Each command prompts for the passphrase, and interactive init asks for confirmation. The program refuses a getpass fallback that would echo the secret. Automation can explicitly use --passphrase-stdin with one bounded newline-terminated secret line from a trusted pipe; never put the secret in command-line arguments, shell history, source code or public logs. The CI tests use synthetic passphrases and this pipe mode; interactive terminal entry was not independently exercised.

The old credentials.json format requires --legacy-plaintext on every command. This explicit compatibility option also permits creating a plaintext state; it is insecure and should not be used for new deployments. Both credential files present, a missing expected file, wrong passphrase, or invalid envelope are refused; there is no automatic fallback, migration or password recovery. Existing V63 states are not silently changed. The tests show that a failed unlock leaves every state file byte-identical.

The vault is protected by the existing owner-only file permissions. It protects credentials at rest against access to the encrypted file without the passphrase, not against a compromised running process, privileged local attacker or weak passphrase guessing. Credentials are decrypted into process memory, not guaranteed to be zeroized. It is not a hardware or OS-backed key store. Historical snapshots and other state retain their existing protection; they are not all newly encrypted. A coordinated rollback of all stores is still outside the security guarantee. No password rotation, legacy migration, admin token export interface, production listener, Windows qualification or real ARTEX validation. The sample containment still expires after 300 seconds.

One branch-only Actions run qualified the exact candidate under Linux Python 3.14.4. Ten new vault/integration tests, eight legacy lifecycle tests adapted to explicit compatibility and three existing demo tests passed. No complete regression or deployment.
