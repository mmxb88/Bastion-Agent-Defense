# V0.94 — Protected policy timing qualification

Candidate only; V0.93 remains the published alpha.

## Changes
- The protected-file observation budget includes initial and final trusted policy checks.
- Budget admission occurs before the first file, including after root validation, and before subsequent files.
- Late nominal matches are withheld; independently confirmed drift and critical findings survive timing uncertainty.
- Policy verification failure remains latched; no automatic re-enrollment.

## Evidence
- [Final targeted qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48212850266): 41 Windows and 41 Linux tests passed, zero skips or failures.
- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48213255586), commit e6e35f74a99b93b97f303617eff2261f7bf3c835: FAILED on both platforms (one identical V89 deterministic timing test; Windows 1158 passed, Linux 1172 passed, 109/95 conditional skips respectively). The old clock fixture expired before first-file admission under V94. The corrected fixture permits first admission and expires before the second; the critical-drift assertion remains unchanged. Full regression and exact package/source parity must be requalified before release.
- [Exact package and native gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48213261810), commit 48105b81936c75a389f359b1dab28c6f51cb86c8: 12 staged tests passed; repeat build identical. All three native Windows lifecycle scenarios passed on the exact archive: code integrity, policy fault and recovery, critical configuration drift and deletion, restricted operator access, restart and retained history after unregister.
- [Retained candidate artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48213261810/artifacts/16241901822), expires December 16, 2026.
- ZIP: Bastion-V94-Windows-preview.zip, 4,468,543 bytes. SHA-256: 41ae7333382a6be936176c48abf88a3e60be9156481b1c218d3dc6cf1c7deded.
- Manifest SHA-256: 9e57595fafb2c6db3adce8e7845ab52014686c7cae6d8bf35fe62d939e981038.
- Outer artifact SHA-256: 739bc3859b83e6c1dc66216a0fabbfd2f6da22c86eac7c1c984ced3753b016f1.

## Verified release source
[Clean tree verification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48213519843) passed at d7afdf8f2cac954469ce935b09cea33ff1b666c2: 545 entries, 543 exact native blob/mode entries and two reviewed documentation entries; published V0.93 ancestry verified. This historical receipt predates the timing fixture correction. Requalify the clean source tree and exact archive; do not assume a documentation-only delta.

## Limits and release requirements
Trusted roots and externally approved pins are required. Snapshot integrity does not demonstrate continuous protection or attribution. Time checks reject late results on return and prevent additional admissions; they cannot forcibly interrupt a blocked native call. No new containment or demonstrated ARTEX-specific efficacy. Unsigned experimental alpha for authorized isolated evaluation only. Full cross-platform regression, three native lifecycle jobs, exact clean tree and public checksum verification remain required.

## Superseding corrected qualification — 2026-12-09

Both corrected workflows explicitly checked out and verified clean source commit `0f3325cc99e48a1b1bc0c9006d8f5874a0543504`. Workflow trigger commits are not the release source. Earlier failed regression and earlier archive above remain historical evidence, not release authorization.

- [Corrected full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48352716234): 1,268 discovered/run per platform; Windows 1,159 passed, 109 skipped; Ubuntu 1,173 passed, 95 skipped. Zero failures/errors/expected failures.
- [Corrected package and native qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48357395221): 12 installed-stage tests passed; repeat archive identical from same staged dependencies; three independent native gates passed (code, policy, critical configuration) on that exact archive.
- [Retained corrected artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48357395221/artifacts/16312260133).
- Exact inner ZIP: Bastion-V94-Windows-preview.zip, 4,468,557 bytes, SHA-256 `92e5bb14f30e6bd1e91cb4dac277020fa28d0b0e0db37a8a1169f0e0a5545eb6`.
- Manifest SHA-256 `c54d830274eb61d73dedc09bdceb27e9dcaf4510cf6a8ee82e8c716a60cf0fb0`; outer artifact SHA-256 `d3c0c43609ccd3887e313dfdb35d05af319f6dca8f7dde787df0f935b58a7133`.

The corrected source and archive gates passed. Integration must preserve exact code, tests and packaging inputs, and public download verification is still required. No claim of signed production release or complete endpoint protection.
