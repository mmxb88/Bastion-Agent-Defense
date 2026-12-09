# V0.92 — Service deadline and lifecycle qualification

Qualified candidate approved for exact-byte publication following final receipt checks; V0.91 remains the previous published alpha.

## Changes
- Startup and periodic inspection enforce a monotonic observation deadline. Late nominal observations cannot be admitted as fresh; degraded reports still reach the trusted sink, including urgent retained findings.
- The persistent host shares the absolute startup deadline across state acquisition, review construction and nested sensor admission. Clock rollback and exhaustion refuse admission. Existing lease cleanup is preserved.
- The SCM adapter reports STOP_PENDING on inspection failure before cleanup. A failed SCM notification does not suppress cleanup. Faults do not become successful shutdowns.

## Evidence
- [Final targeted qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48206245198): 42 passed on each platform, one conditional skip each, zero failures. Earlier runs are superseded by this gate.
- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48206644893), commit 3cf66e70a80a50aa472fe16e16e7b1780588b0eb: Linux: 1,258 discovered/run, 1,163 passed, 95 conditional skips, zero failures/errors/expected failures (119.432 s). Windows: 1,258 discovered/run, 1,149 passed, 109 conditional skips, zero failures/errors/expected failures (1009.894 s).
- [Exact package and native gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48206650573), commit ceb89755c15cf240f950444eb2c53908ac5da458: package job passed, 12 prior process calibration and partial-observation tests passed on installed staging; identical repeated build. All three native scenarios passed on the identical ZIP: installed code integrity, policy fault and restoration, critical configuration drift and deletion, restricted operator access, restart and retained history after unregister.
- [Retained archive](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48206650573/artifacts/16238916367), expires December 16, 2026.
- ZIP: Bastion-V92-Windows-preview.zip, 4,468,141 bytes. SHA-256: 2ed613060741c591704494c3e8f7f3e89043a4bdab961df6b1a06b358f14ab8c.
- Manifest SHA-256: 6208b35c409cc3a2ec5be10d5f9b5a4dd9f564b1d9a7059bf970e45f1612dfd6.
- Outer artifact SHA-256: eed6eb7159ce84577175e2951723f211c55b10275988899cecd67bf584669e8b.

## Verified release source
[Clean source tree verification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48207091878) passed at 5e5f26939b328e6846b5cab954fee018816395b9: 543 entries, 541 exact native blob/mode entries and two reviewed documentation entries. Published V0.91 ancestry was verified. Final receipt edits require an exact documentation-only delta check.

## Limits and release requirements
Deadlines detect lateness when synchronous operations return; they cannot interrupt blocked native I/O or a blocked sink. A sink that already accepted a report cannot be rolled back by the deadline check. No new host-wide containment, kernel defense or demonstrated ARTEX-specific efficacy. Unsigned experimental alpha, isolated authorized evaluation only. Exact archive and full regression must pass before publication; verify clean source ancestry and public checksum.
