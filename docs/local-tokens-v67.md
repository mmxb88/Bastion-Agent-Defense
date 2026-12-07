# V0.67 — offline local sample bearer token lifecycle

For an encrypted admin-enabled sample state initialized in V66 or later, install the current package from source in an activated virtual environment. Stop the service before changing credentials.

```sh
bastion-local token-status ./private-state --actor allowed
bastion-local token-renew ./private-state --actor allowed
bastion-local token-revoke ./private-state --actor allowed
bastion-local token-show ./private-state --actor allowed
```

The actor must be explicit: allowed or contained. Renewal creates a new random 256-bit bearer token, including after revocation. Revocation removes the active token; it does not change containment state. An already revoked token is a no-op. Status and mutation commands do not print secrets. Token display is explicitly restricted to interactive stdout without passphrase pipe mode; keep terminal output private. Interactive display itself was not independently exercised in a real terminal. The sample exercise requires active credentials and an active synthetic containment.

All operations require vault unlock, a healthy authenticated state and exclusive local owner lock. Mutation validates the proposed credential payload, anchors an administrative intent, writes and verifies an encrypted staging file, atomically replaces the vault with directory fsync, verifies the replacement and anchors the result. Audit stores actor, operation, intent fingerprint and outcome, not bearer secrets. The audit and checkpoint files intentionally change; other state files remain byte-identical during the tested renewal. Any incomplete intent or pending file refuses normal startup; no automatic recovery is implemented for interrupted token operations. Do not manually delete pending files or reinitialize state to force admission. The test injects a replacement exception; it is not a physical power-cut qualification.

Real HTTP tests verify that old allowed tokens are refused (403) and newly issued allowed tokens are accepted (200) after service restarts. Revoking and reissuing a contained actor's token does not lift containment. Old encrypted vault backups can still restore old tokens in the trusted local threat model; this change does not provide independent anti-rollback protection for the vault or revocation of historical copies. No live rotation, external identity provider, arbitrary users, production deployment or Windows qualification. No real ARTEX efficacy established.

Qualification: 48/48 targeted tests passed (8 new, 40 existing) under Linux Python 3.14.4; the complete regression suite was not rerun. One Actions run used because direct local Git retrieval failed with DNS resolution error.
