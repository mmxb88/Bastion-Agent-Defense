# v0.13.0-alpha — loopback HTTP qualification

Eight integration tests exercise real TCP/HTTP connections to an ephemeral IPv4 loopback WSGI server. The test server uses synthetic in-memory bearer credentials, a temporary SQLite containment and replay store, authenticated configuration, request-time watchdog and the existing rate limiter. The admin command is called locally, not over HTTP. No external listener or network targets, production deployment, ARTEX execution or attack emulation beyond the named defensive scenarios.

The concurrency test submits 16 requests through four worker threads from the same loopback IP and checks 8 HTTP 200 and 8 HTTP 429, with exactly eight application invocations. This is not distributed-source traffic or throughput benchmarking. Other scenarios test missing/spoofed identity, containment, revocation, protected identity, tampered configuration and lost containment database. The standard-library server and test authentication are laboratory fixtures, not production recommendations. No TLS, independent checkpoint store, administrative audit integration or process crash test in this harness.

Run: python -m unittest discover -s tests -p test_http_lab.py -v

Full suite: python -m unittest discover -s tests -q

Next: clean up existing resource warnings; independently supervise service health; qualify under representative benign traffic and bounded overload with a production-grade server in an authorized lab.
