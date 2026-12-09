# V0.93 — Evidence freshness qualification

Qualified candidate for exact-byte publication following final receipt checks; V0.92 remains the previous published alpha.

## Changes
- Cached task reference drift remains a review finding and is retained in the authenticated journal. It is labeled cached, not newly observed.
- Only independently fresh persistence changes can participate in new cooccurrence signals. Mixed fresh and cached findings preserve both categories without attribution.
- The local status projection retains the cached task label even when its last authenticated reference comparison differed.
- Direct status observation rejects reads taking five seconds or more, or invalid/reversed elapsed clocks. A running SCM state without a valid nonzero process identifier is uncertain, not a current healthy observation.

## Evidence
- [Final targeted qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48209149116): Windows 25 passed; Linux 22 passed and three conditional Windows-only skips. Zero failures.
- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48210082575), commit 5ab1aa68e0aae67286df1a01dd374b30fc2577f0: Linux 1,263 discovered/run, 1,168 passed, 95 conditional skips, zero failures/errors/expected failures (133.129 s). Windows: 1,263 discovered/run, 1,154 passed, 109 conditional skips, zero failures/errors/expected failures (1182.665 s).
- [Exact package and native gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48210087727), commit d7d7d5456be2204329ee6d35173bc7884ebf45cf: package job passed; 12 installed-stage calibration tests passed, repeat build identical, all three native Windows service lifecycle jobs passed on the exact archive.
- [Retained candidate artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48210087727/artifacts/16239389274), expires December 16, 2026.
- ZIP: Bastion-V93-Windows-preview.zip, 4,468,496 bytes. SHA-256: 4e6fa8a4c0ba08ce62e0b235608e897c9b7aa5da106cf415604d9d4eac81696b.
- Manifest SHA-256: 459eb8b1261871c4a410d043c042cb51daf31cd123623d4b286b47322ca9fbbf.
- Outer artifact SHA-256: c0255a2a066c820d8c56346462ef41dbfd431a5d79d4e5c49265186434fefb52.

## Verified release source
[Clean tree verification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48211704310) passed at edd0a534d504ea1bbddffd0cc17d245af40708f5: 544 entries, 542 exact native blob/mode entries and two reviewed documentation entries; published V0.92 ancestry verified. Final receipt edits require an exact documentation-only delta check.

## Limits and release requirements
The local projection is not independently authenticated. A valid PID and recent timestamp do not prove the same service instance produced the snapshot. Cooccurrence does not prove attribution or malicious intent. Elapsed-time checks reject late results on return, not cancel blocked native reads. No new containment, kernel defense or demonstrated ARTEX-specific efficacy. Unsigned experimental alpha for isolated authorized evaluation only. Windows full regression and exact clean tree are verified; public checksum verification remains required.
