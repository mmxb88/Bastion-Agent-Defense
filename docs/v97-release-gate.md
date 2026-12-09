# V0.97 experimental alpha qualification

Exact source: `c652a2a20e0953a3316280138e50869e10f8b97a`.

- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48380444305): Windows 1,326 discovered, 1,217 passed, 109 skipped; Linux 1,326 discovered, 1,224 passed, 102 skipped. Zero failures/errors.
- [Native archive](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48380453485): 24 installed-stage tests and three native lifecycle jobs passed. Repeat archive identical from same staged dependencies.
- [R5 targeted qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48380009891): 89 passed, 31 skipped.
- Artifact 16322988723, wrapper SHA-256 `b927ef22cda8cd35411e2902f78f8c83dde0534a697c4965376e16996bf07cbf`.
- Bastion-V97-Windows-preview.zip, 4,527,453 bytes, SHA-256 `d26609435f6661e40f58e597c0f4fe06c2851b4541aa0b5cc89a264cd55422db`.
- Manifest SHA-256 `66684ec1c759e892c0990a195f7ba39c957c14f87382f5632cd88304e7f5283b`.

Laboratory controls only: fixed owned worker, authenticated temporary approval, optional anchored transition journal with independently retained checkpoint, native critical-process classification, opt-in managed loopback socket shutdown (up to 32 sockets). Closing connections is irreversible; new connections can be admitted on verified release. Trusted callers must not detach or duplicate sockets. No arbitrary process enforcement, host firewall, permanent audit deployment, demonstrated ARTEX-specific efficacy or production certification. Unsigned alpha for authorized isolated evaluation.
