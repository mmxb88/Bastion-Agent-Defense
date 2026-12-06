# v0.26.0-alpha — integrated visibility qualification

The V0.25 passive monitor is exercised against the actual V0.24 asynchronous queue, real containment decisions and IPv4 loopback HTTP. Three additional tests cover stalled delivery and recovery, queue loss, and idle/clean shutdown. The stall timer uses an injected clock, while HTTP, the worker, queue and sink blocking are real. A latched visibility alert remains after recovery. Legitimate access remains HTTP 200 and contained access HTTP 403 during the tested stall.

The exact candidate commit 02891f6cc8be35fd05660b2c695d896f3077efe9 passed the complete 309-test suite on a public GitHub-hosted Ubuntu runner with Python 3.14.4 and warnings treated as errors. Run 47683121134, job 146188500639. Direct GitHub DNS resolution in the local environment was unavailable, so a single branch-only CI workflow was used. No third-party actions or dependencies were needed. The main publication contains the identical Python source/test blobs, excluding the one-off workflow. No independent process isolation, durable incident retention, real ARTEX evaluation or production readiness is established.

Next: durable security incident retention and independently authenticated visibility export, without coupling denial availability to telemetry persistence.
