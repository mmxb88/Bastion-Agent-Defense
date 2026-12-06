# v0.10.0-alpha — authenticated startup

The reference WSGI factory authenticates exact configuration bytes before decoding or constructing middleware. Strict JSON schema v1 rejects unknown, missing and duplicate fields and bounds numeric limits and protected identities. The verified configuration is used directly to compose the local rate limiter and containment gate. The existing durable containment database is reopened, never silently initialized.

The caller supplies a trusted checkpoint, key, expected generation, instance and database path. These inputs and the runtime process require independent protection. The database path is not authenticated by the configuration; database replacement and tampering remain outside this guarantee. Configuration equality checks the containment metadata, not the entire database. The factory does not start a network listener, authenticate end users, enforce operator authentication, monitor live code integrity or connect the audit module. Authentication upstream must supply trusted REMOTE_USER and REMOTE_ADDR. Rate limits remain process-local. A failing startup must not be bypassed with an unprotected app. No real ARTEX test, production deployment or external traffic.

Next: independent checkpoint store, operational startup/recovery procedure, audit integration, local service and overload tests.
