# v0.4.0-alpha — WSGI containment enforcement

ContainmentGate is a reference enforcement adapter for authenticated WSGI routes. Configure a fixed asset per gate and place trusted authentication before the gate. REMOTE_USER must be set by that authentication layer, never by direct client headers or an untrusted proxy. Identity canonicalization, authentication, operator authorization and replay prevention remain external.

A missing/invalid identity or an actively contained exact scope yields 403. An unavailable or malformed backend result yields 503; only a clear result reaches the application. Errors return generic uncached bodies. The reference rate-limiting middleware can be composed with this gate. Protected identities remain subject to the gate's availability policy and rate limits.

This is a per-request check, not cancellation of in-flight requests, firewall isolation, session revocation or a multi-process security boundary. A concurrent approval after check does not retroactively block that request. Fail-closed behavior can cause service disruption during faults. No live listener, external traffic, production deployment or ARTEX-specific qualification was performed. Test cases use the Python WSGI validator and a synthetic application.

Next: trusted operator authorization, durable audit, recovery/availability evaluation, integration tests against a real authenticated service.
