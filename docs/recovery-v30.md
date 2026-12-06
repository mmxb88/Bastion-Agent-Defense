# v0.30.0-alpha — read-only incident recovery diagnosis

The diagnose function opens three existing, distinct SQLite files in read-only mode. Stop writers first or supply consistent offline copies. It independently authenticates both checkpoints and validates the bounded journal chain, comparing checkpoint tags at their exact sequence positions. The returned RecoveryReport contains a status and available sequence counts, without disclosing event payloads or keys.

Possible outcomes: consistent, possible_unanchored_append, possible_partial_checkpoint, unexpected_divergence, anchor_not_in_chain, unavailable_or_invalid and invalid_storage_layout. Possible interrupted writes are hypotheses, not proof of benign causation or authorization to repair. The function neither advances anchors nor rewrites evidence, and does not create missing databases. Tests verify unchanged database bytes in the normal offline case. SQLite sidecar behavior for live/WAL databases is not qualified. No atomic snapshot across the three stores; do not use with active writers. Require three separate keys and protect diagnostic credentials. The format validation mirrors current audit/anchor formats and must be maintained with them.

A consistent result does not establish freshness if all three stores were rolled back together, nor exclude compromise of the signing keys. Keep an independent trusted reference. No automated repair, recovery authorization, separate-host witness or real ARTEX evaluation. Preserve original evidence and escalate discrepancies to a trusted operator.

Thirteen new tests and 337 regressions passed on candidate e1c2bd8ab460cb42055553b1e0ebbc7e7f4c05e2. Next: independent witness transport and controlled operator recovery, then long-window behavioral detection.
