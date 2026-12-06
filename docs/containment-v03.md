# v0.3.0-alpha — scoped containment decision engine

The new module records temporary operator-approved decisions scoped to an exact asset and actor pair. It does not install firewall rules, modify accounts, or enforce decisions in the existing WSGI middleware. No correlation signal automatically initiates a decision.

Default maximum duration: 300 seconds (configurable up to 3600). Default capacity: 256 active scopes (up to 4096). Protected assets and actors cannot be contained by this module. An active scope cannot be extended in place. Expiry is evaluated on approve/check. Revision-matched revocation is available even if the clock is unhealthy. Clock regression returns unavailable rather than asserting that a scope is clear.

Trusted callers must authenticate and authorize the operator, bind approval to the exact scope and TTL, and enforce replay prevention and canonical identity mapping. An approval_id is a validated nonempty label, not a credential, unique token, or durable audit record; it is not retained. No wildcard interpretation is implemented. Revision numbers and decisions are process-local and reset on restart. A deployment must handle unavailable explicitly and avoid treating it as clear. There is no persistence, network action, or distributed enforcement. Protected identities are configuration safeguards, not verified identity privileges.

Next gate: authenticated adapter, actual request enforcement, control-plane isolation, audit trail, and benign-traffic tests before any deployment. No demonstrated ARTEX-specific efficacy.

Run: python -m unittest discover -s tests -v
