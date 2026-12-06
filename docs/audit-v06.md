# v0.6.0-alpha — local authenticated audit chain

SQLite-backed append and verification use HMAC-SHA-256 over stream identity, sequence, predecessor and event payload. A trusted external checkpoint is mandatory to detect truncation through the checkpoint. Uncheckpointed suffix deletion is not detectable. The caller must securely retain the newest checkpoint outside the database, prevent rollback and provision independent high-entropy keys. This module does not implement that external store.

Each append verifies the entire bounded chain in a write transaction; this is O(n), not a high-throughput production logger. Capacity rejects further writes; rotation and retention are not implemented. SQLite/database path permissions and encryption are external; payloads contain identifiers in plaintext. Compromise of key and checkpoint defeats this protection. No timestamps or proof of completeness, and no automatic integration with Admin yet.

Credential repr now hides the secret; serialization, memory access and explicit field access can still expose it. Durable admin nonce storage is deferred; restart still resets anti-replay and containment. No production deployment or live attack qualification.
