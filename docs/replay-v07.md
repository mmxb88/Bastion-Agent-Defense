# v0.7.0-alpha — persistent replay protection

Opt-in ReplayStore reserves authenticated nonces in a local SQLite transaction before administrative execution. Explicit initialization must use a new file; reopening uses read/write mode without creation. Audience and capacity must match. The persisted wall-clock high-water mark detects rollback relative to recorded observations. Capacity is bounded; expired reservations are removed. Backend failure consumes the reservation; this is not exactly-once execution.

The local database and parent directory must be trusted and protected by OS permissions. Malicious database edits, replacement with an older snapshot, or key compromise are not prevented. A compromised administrator can still authorize commands. Containment state and revisions remain process-local: a previously unused revocation command could refer to a reused revision after restart. Do not deploy without persistent revision/epoch handling, protected recovery and an audit integration. Default Admin without ReplayStore retains in-memory behavior. Tests reopen the database and recreate Admin objects; no OS crash/power-loss or distributed service qualification. No ARTEX-specific efficacy established.

Next: durable containment state and epoch-safe revocation, automatic authenticated audit integration, recovery and integrity monitoring.
