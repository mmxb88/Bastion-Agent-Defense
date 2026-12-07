# V0.62 — installable Python alpha

From a checkout of this repository, create and activate a Python virtual environment, then run:

```sh
python -m pip install .
bastion-demo
```

Alternatively run `python -m bastion.demo` after installation. The distribution name is bastion-agent-defense, version 0.62.0a1. The declared interpreter minimum is Python 3.11; this qualification covers Python 3.14.4 on Linux only, not all declared versions or operating systems. The direct dependency is cryptography==46.0.4. Build dependencies and transitive dependencies are not fully locked; a clean build may require network access to package indexes.

A wheel was built from the exact candidate, with all 43 Python source files byte-identical to the checkout and only the package and distribution metadata included. Its size was 59909 bytes and SHA-256 a9f99f618abbbf0f87082eb406c31922d90a34521d99b01c9b2fe1a1426b97ec. A separate fresh virtual environment installed the wheel and dependencies. pip check succeeded. Metadata and import origin were verified outside the checkout, and both the installed console entry point and isolated Python module self-tests succeeded. The console help worked, and an unsupported non-loopback host argument was rejected with exit code 2. This is evidence of the exact wheel built during CI, not a reproducible-build guarantee or a downloadable wheel release. The wheel was not retained as a release artifact.

Interactive mode: `bastion-demo --serve` starts the existing ephemeral loopback demonstration. Treat printed synthetic tokens as private. No persistent installation as a system service, real-target integration, license grant, PyPI publication, or production security qualification is provided. See local-demo-v61.md for detailed limitations. No real ARTEX efficacy established.

One branch-only GitHub Actions run qualified building and clean installation. No existing runtime code or tests were changed and no complete regression was rerun.
