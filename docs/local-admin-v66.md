# V0.66 — offline local sample administration

New encrypted V66 states provision four independent administrative keys in the credential vault, a persistent nonce store, a bounded HMAC audit journal and two authenticated checkpoint stores. Existing states remain readable but do not gain administration automatically; no admin upgrade is provided. Never reinitialize an existing state. Administration is restricted to the two synthetic local sample identities and the sample asset. It requires the vault passphrase and an exclusive state lock with the service stopped.

Examples for a newly initialized V66 state:

```sh
bastion-local status ./private-state
bastion-local contain ./private-state --ttl 300
# Use the exact revision returned by status:
bastion-local release ./private-state --revision 1
```

The revision above is illustrative, not a universal revision. The default actor is contained; --actor allowed selects the protected sample identity. The protected identity cannot be confined. TTL is 1–300 seconds; stale revisions cannot release a newer decision. The command locally constructs and authenticates a short-lived HMAC request using a fresh random nonce and the dedicated command key. The existing Admin module reserves the nonce and records intent and result using the existing AdminJournal with two agreeing checkpoints. The audit has capacity 4096 records, two per mutation attempt admitted to the journal. Missing/tampered admin storage or incomplete intent refuses normal startup for admin-enabled states. Status reads containment via the existing backend (which may update expiry/high-water state); status is not an audited mutation. Result uncertainty is not reported as success.

The authenticated journal is not encrypted; it stores synthetic actor/operation/result metadata, not secrets. All files remain in the trusted local directory; the second checkpoint is not independently hosted. Local operator authentication is vault possession, not an independent multi-user authorization system. The audit does not retroactively authenticate initial synthetic containment or protect arbitrary direct database modification by the trusted owner. No online admin interface, production listener, migration of old states to admin-enabled mode, credential revocation, Windows qualification or real ARTEX efficacy is provided.

Qualification: 93/93 targeted tests passed on Linux Python 3.14.4 (10 new, 83 existing). Real local HTTP requests validated release and renewed containment across service starts. The complete regression suite was not rerun. No external deployment.
