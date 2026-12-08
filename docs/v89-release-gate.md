# V0.89 — Critical configuration integrity qualification

Status: qualified alpha candidate, approved for exact-byte release after final publication gates. V0.88 remains the previous published alpha.

## Implemented behavior

Policy schema 2 allows an administrator to designate a nonempty, explicitly selected subset of pinned files as critical, using `critical_files`. Schema 1 remains compatible and does not assign critical priority. The policy bytes and expected file hashes must be provided from an independently trusted source.

Confirmed changes and deletion of critical files, including disappearance of a nested parent directory, trigger urgent review. Unsupported parent types and uncertain reads remain unavailable observations, not confirmed deletion. Confirmed drift survives a later cycle timing or policy failure. The authenticated journal retains summarized alerts when evidence storage remains available. No file contents, paths or credentials are added to the public status projection.

The selected-file monitor remains read-only and limited to one trusted local root, 64 files, 32 MiB per file and 128 MiB reserved reads per cycle. Polling can miss transient changes. The duration check is not a cancellable native I/O deadline. No automatic repair, containment, host-wide blocking, kernel protection or ARTEX-specific efficacy is claimed.

## Verified qualification receipts

- [Targeted Windows/Linux gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48169503869): 42/42 per platform, no failures or skips; includes ten new critical-configuration tests.
- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48170257591), commit `0554ec021754065de92ec780577e7c10a499088a`: Linux 1,219 discovered/run, 1,124 passed, 95 conditional skips, zero failures/errors/expected failures, 178.898 s. Initial Windows regression failed one test; see successful recovery below.
- [Native critical lifecycle](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48170424418), commit `61cb8de67c8ea29d5470ea17536e5212798019fc`: install, refusal of wrong pins and tampered staging, restricted operator access, urgent drift after restart, restoration observed, live critical deletion with distinct retained urgent sequence, unregister with evidence retained. One native test passed, no skips.
- [Exact-archive legacy integrity](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48172139860): two additional native tests passed on identical archive bytes, no skips (code 98.435 s, policy 94.585 s). Code integrity drift and urgent policy failure retained; policy-fault history remains after administrator restores policy.
- Earlier native runs [48169187629](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48169187629) and [48169904868](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48169904868) failed. The former attempted administrator status access refused by the product ACL. The latter failed the restricted operator admission assertion. The succeeding harness uses separate disposable-lab receipts and sequence comparison rather than requiring an exact count of historic urgent entries. Product ACLs were not changed.

## Exact distribution

Artifact [16220668332](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48170424418/artifacts/16220668332), expires December 15, 2026. Inner ZIP `Bastion-V89-Windows-preview.zip`, 4,465,971 bytes.

- Inner SHA-256: `1321e310090f26670d4bfbf20220b6244acaf43ce6499852ee3837ee45c4e30a`
- Package manifest SHA-256: `350c637035a5cff9d46a1c67e63c791b2968c3c51d12b9e1eef2a436cd2ecb63`
- Outer artifact SHA-256: `2561d653acdf0dd0c2e0ff4d2bb2a0a689a145495094159526d50d34e00a0b13`

Windows x64 CPython 3.12 evaluation archive; unsigned alpha for authorized isolated evaluation only. No rebuild may substitute for the qualified bytes without fresh qualification.

## Clean source verification

[Complete Git tree gate](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48173059645) passed for commit `1c14b54dbad5c25d139721cd810ead14b97f69ba`: 538 entries, 536 identical qualified blob/mode entries and two reviewed documentation entries. The regression and native qualification commits differ only by two test harness files and one qualification workflow. No runtime or package source differs. Subsequent documentation-only updates do not alter those inputs.

## Windows regression recovery

The original Windows full regression (run 48170257591) completed with 1,109 passed, 109 conditional skips and one failure in the HTTP restore scenario. The test could count a checkpoint which began before the event but finished afterward. The test-only correction deliberately blocks the first empty checkpoint at anchor advance, observes the denial, releases the checkpoint, and requires a second committed snapshot before checking restored event identity. No runtime source, package or security assertion changed. [Recovery run](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48177773326) on commit `bef75573f44ce58daeeb67a90026278694ad8d05`: Windows ten repetitions passed; Linux 26/26 related tests passed; full Windows recovery passed: 1,219 discovered/run, 1,110 passed, 109 conditional skips, zero failures/errors/expected failures, 878.323 s. The exact corrected test blob `b39bc3e2193ea15c095ffbd0e970c1755c311909` is included in the clean release tree. The runtime does not guarantee a final checkpoint at shutdown.

## Final publication gates

Windows regression complete. Verify the final clean tree against the native source and the exact corrected regression test, verify main still descends from V0.88, publish exact retained archive and checksum, and verify public download SHA-256. Keep the V0.88 release and all candidate evidence intact.
