# V0.61 — autonomous local demonstration

From a checkout of this repository, use a Python virtual environment and install the existing optional dependency:
```sh
python -m venv .venv
# Activate the environment for your operating system.
python -m pip install -r requirements-context-crypto.txt
python -m bastion.demo
```

The default command creates fresh temporary state and independently generated session keys, provisions signed schema 6, initializes the witnessed rotating encrypted journal, and starts a real IPv4 loopback HTTP listener on an ephemeral port. It verifies authorized access (200), containment (403), missing authentication (403), spoofed identity headers (403), an authenticated contextual annotation on the actual observed denial, matching checkpoints, health, and shutdown. It prints a JSON report without tokens. Normal shutdown removes the temporary directory. No existing user state is accessed or modified.

For interactive use, run `python -m bastion.demo --serve`. This prints the loopback URL and temporary bearer tokens to the local terminal. Use the allowed or contained token with an HTTP client in an Authorization: Bearer header. Do not share these tokens or put the command's output into public logs. The synthetic containment expires after 300 seconds; the service does not renew it. Ctrl-C stops the listener and workers. The foreground mode demonstrates HTTP decisions; it does not expose an annotation or administration API. There is no option to bind a non-loopback host. The test-only standard-library WSGI server is not a production server. No TLS, external identity provider, persistent service installation, automatic supervisor, independent physical witness or crash cleanup guarantee is provided. This is a disposable demo, not a persistent operational deployment. Windows/macOS not qualified in this run. No real ARTEX efficacy established.

One GitHub Actions run after local Git DNS failure: three CLI/process tests passed under Python 3.14.4 and cryptography 46.0.4. An additional standalone self-test completed successfully. Existing runtime source and tests unchanged; no full-suite rerun.
