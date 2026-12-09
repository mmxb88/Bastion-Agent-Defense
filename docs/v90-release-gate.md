# V0.90 — Sensor resilience qualification

Status: qualified candidate approved for exact-byte alpha publication after final receipt and source checks. V0.89 remains the previous published alpha.

## Changes

- Independent process watchdog latches sampling gaps even without consumer polling. Previously accepted batches remain available to the consumer; late results cannot restore healthy coverage. The watchdog and worker share a bounded join budget, and partial thread admission faults remain latched.
- Dashboard worker does not own Tk objects through a bound target. Invalid clocks, worker startup failure and expired results clear stale observations. No second observation worker is launched while the first is outstanding.
- Protected-file cycles stop admitting additional files after intermediate timing uncertainty, preserving confirmed drift and invalidating incomplete matches.
- Completed installed-code inventory mismatches retain their urgent review status rather than being downgraded by final clock uncertainty.
- Integration qualification covers independent process loss, authenticated urgent alert retention and explicit service failure.

## Verified targeted receipts

- [Dashboard](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48173965156): Windows 11/11, Linux 11/11.
- [Process watchdog including admission failure](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48179545467): Windows 11/11, Linux 10/10 plus one native-only skip.
- [Protected-file budget](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48179143614): 22/22 on each platform.
- [Installed integrity](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48179383334): Windows 11/11, Linux 10/10 plus one native-only skip.
- [Service integration](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48179751540): Windows 44/44, Linux 41/41 plus three native-only skips.

193 passed executions across these targeted gates (not a count of unique test cases). These precede the final versioned package.

## Full regression and exact package

- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48181401607), commit `9e02315ebcfad2618a783e91aafa93e4dc496179`: Linux completed: 1,232 discovered/run, 1,137 passed, 95 conditional skips, zero failures/errors/expected failures, 132.631 s. Windows completed: 1,232 discovered/run, 1,123 passed, 109 conditional skips, zero failures/errors/expected failures, 1144.033 s.
- [Native archive gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48181566382), commit `cac668ec2404042891f05c6434baecf670917273`: package job passed; two builds from identical staged inputs produced identical bytes. All three native lifecycle scenarios passed on the exact archive, with no skips: installed-code drift retained, live policy integrity fault retained across administrator restoration, critical drift after restart and live critical deletion retained, restricted operator read and denial, and unregister preserving historical evidence. The regression and package commits differ only by the addition of the native archive qualification workflow.
- [Retained candidate artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48181566382/artifacts/16227131171), expires December 15, 2026. Inner ZIP `Bastion-V90-Windows-preview.zip`, 4,466,894 bytes.
- Inner SHA-256: `253fe67b9353e67c973d51ad36361179e4e9850bc284689c8831cedbe018f0b5`.
- Manifest SHA-256: `ad68dd43bb3463579e1d2a4d3a80b0a42c4360192f3cff2fca7bafa7f953bb8d`.
- Outer artifact SHA-256: `4674a8e0d35da3e2a9abd8a78bd9d2d4dc1a2b4871fc4a4b5acdb2c6b22da25f`.

Reproducibility is limited to identical staged bytes, not independent dependency resolution. No substitution of rebuilt bytes is allowed without fresh qualification.

## Verified release source

[Clean source tree gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48182044686) passed for commit `efdf12e8f042dbb7fc4692516a8416907f147f5b`: 540 entries, 538 exact native blob/mode entries, two reviewed documentation entries. The published V0.89 commit is an ancestor. The V0.89 qualification document and corrected runtime test are unchanged from published V0.89. Later documentation-only receipt updates require an exact final delta check.

## Limits and publication requirements

A watchdog cannot forcibly cancel a blocked native call, guarantee scheduler execution or keep the endpoint responsive during all failures. The dashboard suppresses late results but cannot safely cancel a blocked worker. Polling can miss transient events. Confirmed drift is not proof of malicious intent. No new containment, kernel defense or ARTEX-specific efficacy is established. Unsigned alpha for isolated authorized evaluation.

Before publication: verify complete regressions and all three native receipts, verify clean release source tree against qualified immutable commits, merge without rewriting history, upload exact retained archive with checksum, and verify unauthenticated public download. Preserve V0.89 and earlier receipts.
