# v0.14.0-alpha — independent readiness probe

A supervisor owning a subprocess handle can sample its exit state and query a fixed IPv4 loopback /healthz endpoint. HTTP 204 means the endpoint responded as expected, not proof of security or identity. Other responses, transport failures and process exits have distinct outcomes. The probe neither starts nor terminates services, restarts them, changes enforcement or contacts remote targets.

The test fixture is a separate synthetic Python HTTP child, not an integrated Bastion service. The port-to-process association must be trusted; another local process can imitate the health endpoint. The socket timeout is per operation, not a total deadline. No periodic scheduler, authenticated health protocol, privilege separation, hard deadline or watchdog recovery is implemented. The test readiness pipe uses POSIX select; Windows and macOS were not qualified. Test-only subprocesses are terminated and reaped. Existing SQLite test connections are explicitly closed and the WSGI test supplies QUERY_STRING. No warnings are suppressed.

No ARTEX-specific efficacy or production readiness established. Next: bind a health endpoint to the actual protected application and verify process failure and readiness independently, then qualify representative legitimate traffic and bounded overload.
