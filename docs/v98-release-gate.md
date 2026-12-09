# V0.98 experimental alpha qualification

Exact source: `6353a3d4408c96d3d7feb2f170523d4b3e13ad3e`.

- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48388403004): 1,348 tests discovered and run on each OS. Windows second attempt: 1,239 passed, 109 skipped; Linux: 1,246 passed, 102 skipped. Final zero failures/errors. First Windows attempt: 1,238 passed, 109 skipped, one error in actual HTTPS retention/reopen (read timeout, fail-closed). Repeated unchanged Windows job passed, including that test; root cause of intermittent timeout not established.
- [Native archive](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48388414204): 27 staged tests and three native lifecycle gates passed. Two identical builds from same staged dependencies.
- [Targeted R5](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48387646950): 163 passed, 3 skipped.
- Artifact 16326934587, wrapper SHA-256 `f086e846dac7bdb297a375c952a2b773b17be8e061aeca3d1becea0ea2378181`.
- Bastion-V98-Windows-preview.zip: 4,533,081 bytes, SHA-256 `4dd15216dc2e561265991d4280c7254f34460c943888f3a139541d402259a1e0`.
- Manifest SHA-256 `81b0cd1b2de4cef08917a100e6c29ba249b863787c56406e55fb49c0946c326d`.

Optional independent monitor; high-water marks in memory, journal anchoring via trusted API provisioning and separately retained checkpoint, max 720 anchored samples. Policy digest checks and distribution manifest require independently obtained pins and trusted parent directories. Distribution watch and recovery preflight are API-level, not a complete graphical workflow. Journal authentication proves bytes, not observation truth; coordinated rollback of all trusted stores is outside scope. Inventory not atomic; transient changes may be missed. Recovery assessment is read-only and requires quiescent writers and explicit operator acknowledgement; no permission to restart, repair or clear evidence. No production certification or ARTEX-specific efficacy. Unsigned experimental alpha for authorized isolated evaluation.
