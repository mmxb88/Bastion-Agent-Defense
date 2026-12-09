# V0.91 — Partial observation retention qualification

Qualified candidate approved for exact-byte publication following final receipt checks; V0.90 remains the previous published alpha.

## Changes
- A recognized sampling/delivery fault may carry freshly accepted, validated process changes into a single degraded review. No healthy coverage, causal attribution, or new enforcement is inferred.
- Expired, malformed, unknown-fault or clock-invalid observations do not create a fresh review. A terminal drain without fresh accepted changes does not repeat previously consumed signals.
- Independent fresh persistence inventories can be compared with their authenticated reference when another sensor fails. Missing sources are not treated as empty, and cached tasks are excluded from partial comparison. Full provisioning still requires all sources. Both existing anchors are checked before and after the comparison.
- The existing endpoint journal retains the summary categories and degraded visibility when available.

## Evidence
- [Process integration targeted gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48183028515): Windows 52 passed, Linux 49 passed, three conditional skips.
- [Persistence targeted gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48188837788): 30 passed per platform. These 161 targeted executions preceded the final duplicate-guard correction.
- [Initial full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48197584212): Linux 1,149 passed, 95 skipped, one failure in historical process calibration. Root cause: terminal empty drain repeated activity already consumed. Original candidate ZIP is superseded and must not be published.
- [Corrected full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48198494013), commit 19bbd430756162f95b8abc9c00a554684c9ded0f: Linux 1,246 discovered/run, 1,151 passed, 95 conditional skips, zero failures/errors/expected failures (166.424 s); Windows 1,246 discovered/run, 1,137 passed, 109 conditional skips, zero failures/errors/expected failures (983.609 s).
- [Corrected package and native gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48198529752), commit 96405c249eba7e8c0c5c019f6fcd2427e6f0909f: package job passed, 12 installed-stage calibration and partial-observation tests passed without skips, repeated build from identical staging produced identical bytes. All three native scenarios passed on the identical corrected ZIP with no skips: installed code drift, live policy fault and restoration, critical configuration drift and live deletion, restricted operator admission and historical evidence after unregister.
- [Retained corrected artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48198529752/artifacts/16235530178), expires December 16, 2026.
- ZIP: Bastion-V91-Windows-preview.zip, 4,467,621 bytes; SHA-256: 50424056bd46e4bb780be882adc4de4d9885c217674188ab4e1c605f3b0f4cbd.
- Manifest SHA-256: 57fb2f81566d2c6bade24d1a201884d9bc9c81b1e89940c8eadff021d742d36f.
- Outer artifact SHA-256: f254623addee4b5508967e719db45b1bd0f355072cd249e469509415475c4be9.

## Verified release source
[Clean tree verification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48199314460) passed for bb6d2e19988534f2f49d2cbc8777bd04bcd77b02: 542 entries, 540 exact native entries and two reviewed documentation entries; published V0.90 is an ancestor. Final receipt edits are documentation-only and require an exact delta check.

## Limits and release requirements
Partial observations do not establish continuous coverage or malicious intent. Faults remain latched. Coordinated rollback of all local anchors and reference or key compromise remain outside the local trust model. Unsigned experimental Windows alpha, isolated authorized evaluation only. No new containment, kernel defense, or demonstrated ARTEX-specific efficacy. Release requires successful corrected regressions, all native scenarios, exact clean-tree verification and unauthenticated public checksum verification.
