# V0.88 — candidate release gate

Status: **Qualified alpha source preview. Windows and Linux full regressions, exact-archive native gates and clean release tree verification passed. Permanent distribution publication is a separate gate.**

## Inputs and evidence

- Runtime candidate: [10ae21376e77e80201bb6528c7722d7311cecca4](https://github.com/mmxb88/Bastion-Agent-Defense/commit/10ae21376e77e80201bb6528c7722d7311cecca4), package metadata `0.88.0a1`.
- [Targeted native review](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48159809207): 125 tests reported passed.
- [Native dashboard review](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48159324703): 120 tests reported passed.
- [Native installed preview, separate builds](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48161463767): both fault scenarios passed, 77.058 s (code), 114.698 s (policy), no skips. Wrong pins and modified package refused; protected-file restart drift detected; operator permissions checked; policy fault retained and historical evidence still visible after administrator restoration. The service stops on the tested policy fault. The two builds had different inner ZIP digests, so neither alone establishes both native scenarios on identical bytes.
- [Full regression and exact archive gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48164021015): qualification commit `6f71abaf51c480eceb7893796af8fd1ab63ee93e`; only a workflow was added relative to the runtime candidate. The package job and both independent native scenarios passed on the exact same inner archive digest, including retained code/policy faults and policy-fault history after restoration. Windows full discovery passed: 1,209 tests, 1,100 passed, 109 conditional skips, zero failures/errors/expected failures, 1,008.903 s. The initial Linux regression aborted with exit 134 after Tcl/Tk wrong-thread finalization and a runtime test failure; it is not a passing qualification.
- [Exact package artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48164021015/artifacts/16219621346): temporary artifact; inner ZIP `Bastion-V88-Windows-preview.zip`, 4,465,443 bytes, SHA-256 `a5276ee8100369b6a57ff75ecd71c4c3eb3875d306b26482f100cdc5f8fcaae5`; package manifest SHA-256 `23205b7a9e9f8f2853689c3274b75626bfcf622180d6b5e2c9413d2a6b7e51fa`. Two archives built from the same staged bytes matched. Outer GitHub artifact SHA-256 `eafe1239f3336fb1803aa9060bab939d8f540cb0b01d590702c1770bd839ce62` is distinct from the inner distribution digest. Independent dependency-resolution reproducibility is not established.
- Distribution compatibility: the package build log records Windows Server 2025 and native `cffi-2.1.1-cp312-cp312-win_amd64`, `cryptography-46.0.4-cp311-abi3-win_amd64`, and `pycparser-3.12`. Treat the exact ZIP as a Windows x64 CPython 3.12 evaluation package; the project source's Python >=3.11 requirement is not a claim that this pre-staged native ZIP works on other Python versions.

- [Linux recovery qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48164757326): test-only cleanup change `a4c0d3af182c7cac702276faea7b192b6f46f12f`, workflow commit `22bf4199d3d20e585008bdb8eeef8819593d0c34`. Targeted 27/27 GUI/runtime tests passed in 11.093 s, followed by full Linux discovery: 1,209 tests, 1,114 passed, 95 conditional skips, zero failures/errors/expected failures, 167.109 s. The exact qualified test-only fixture blob `d0d952bf11a549ddefc322ff35c2686a0cc81575` was integrated into the clean branch. No runtime or distribution source was changed.

## Implemented scope

The installed Windows service integrates optional read-only integrity review of administrator-selected external application files, with a separately trusted SHA-256 pin for the approved policy bytes. The monitor checks the policy before and after a polling cycle and latches policy failure for the session. Changed or missing files are review findings; policy integrity loss is urgent review with degraded visibility. The authenticated journal retains alert summaries when evidence storage remains available. The operator dashboard projects nine sensor states and retains compatibility with earlier status schemas; the projection itself is not independently authenticated evidence.

Policy schema 1 specifies one explicit local, non-root directory and one to 64 relative file paths with trusted reference SHA-256 digests. Policy bytes are bounded to 64 KiB, individual file size to 32 MiB, and the cumulative reserved file reads to 128 MiB per cycle (including reserved failed reads). Stable trusted parent directories and regular unlinked files are required. The default ten-second duration check detects exceeded observation time; it is not a cancellable deadline for synchronous native reads.

No automatic policy enrollment from current contents, reference normalization, repair, file quarantine, or host-wide blocking is provided by this sensor. Snapshot polling can miss transient changes; unavailable reads are not clean results. A privileged compromise or coordinated rollback of trusted local evidence stores is not ruled out. No ARTEX-specific, live malware, kernel or production-fleet efficacy claim is supported.

## Publication tree check

The original gate logged 538 tracked entries, including 118 under `bastion/`, 171 under `tests/`, and four under `deploy/windows/`. GitHub comparison of the exact gate commit against the preliminary clean branch before this update returned only three removed temporary workflows, the README change and this documentation addition; no runtime or packaging path changed. This is a GitHub comparison, not an independent per-file rehash of a downloaded checkout. The Linux test-only fix has been incorporated. [Complete Git tree verification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48167459390) passed for `2a1ef614831a35ee21b474d09d70e464997445ba`: 536 entries, 534 exact qualified blob/mode entries, two reviewed documentation files, no unexpected paths or mismatches. Subsequent documentation-only status updates do not change runtime, tests or packaging.

## Release gate checklist

1. Record exact full Windows and Linux discovery, passes, skips and failures from the gate workflow; compare exclusions against the V0.87 baseline. Do not treat a skipped native scenario as a pass.
2. Confirm both native scenarios passed on the same inner ZIP digest, including authenticated urgent policy evidence retention after restoration.
3. Prepare a clean publication branch without temporary qualification workflows. Compare all remaining paths and Git blob identities against the qualification commit; only reviewed documentation/evidence changes are permitted without fresh runtime qualification.
4. Update release documentation with actual final results. Preserve V0.87 and the qualification branch.
5. Publish the exact retained inner ZIP and checksum only after all gates pass; verify the permanent release asset digest. Label as unsigned alpha for authorized isolated evaluation only. No paid services or deployment to a user machine.

The source qualification gates are complete. Permanent distribution publication requires verification of the exact retained archive and its public asset SHA-256.
