# v0.5.0-alpha — local administrative authentication

Commands authenticate a canonical versioned payload using HMAC-SHA-256, including key ID, audience, nonce, operation, exact asset/actor, validity and operation value (TTL or revision). Use randomly generated independent keys of at least 32 bytes. Credentials limit assets and operations; key possession is not proof of human approval. Never log or serialize Credential instances (their default representation includes the secret). No keys are provisioned here; test fixtures are not real credentials.

Replay protection is in-memory, single instance only. Use unique nonces per key and separate audiences/keys for distinct instances. Full nonce cache rejects new valid commands rather than evicting live entries. Restart resets replay history and containment state; do not expose this adapter remotely or deploy it in production. Wall-clock rollback is detected within a process; forward clock jumps and restart remain limitations. Authenticated unsuccessful commands consume their nonce. No durable audit, key rotation, network transport, operator MFA, or separation of duties. Raw containment methods must remain private to trusted callers; the adapter does not enforce process isolation.

Default validity at most 60 seconds, configurable up to 300; default cache capacity 4096. Backend TTL and protected-identity constraints still apply. This is local command authentication, not asymmetric digital signing or remote attack detection. Next: secret representation hardening, persistent anti-replay, audit and integration qualification.

Run: python -m unittest discover -s tests -v
