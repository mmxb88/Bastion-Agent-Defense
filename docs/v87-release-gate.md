# V0.87 — source preview release gate

Status: **Qualified source preview; not a production release.**

## Exact qualification inputs

- Integrated candidate: `c9f6ca9a4e4eff226e3d78eb67254b33fb54e2d5`.
- [Cross-platform regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48146214345): Linux Ubuntu 24.04, 1,189 discovered, 1,094 passed, 95 skipped, zero failures/errors, 112.815 seconds. Windows Server 2025, 1,189 discovered, 1,080 passed, 109 skipped, zero failures/errors, 1155.831 seconds.
- [Native installed preview](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48143617407): Windows Server 2025, one opt-in installation/restart/unregistration scenario passed in 112.663 seconds, including separate operator access and denial checks, wrong package pin refusal, altered package refusal, and installed code drift retention.
- [Final alpha package qualification](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48149968288): exact commit `50de5d41a951f7cc3eacd77d5f2817d2d8407601`, installed metadata 0.87.0a1, one native scenario passed in 105.816 seconds.
- [Final qualified preview artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48149968288/artifacts/16209918848): temporary CI artifact, not a signed release. Inner ZIP 4,458,957 bytes, SHA-256 `b325b6b4a7007208b83fb8257c93ea6abea43f0ae9451d530a7c5e0b43dd9c5e`. Manifest SHA-256 `b98f00a7a7d2488fe3d88e482fb009f70837ddfb5f176bd6dc47243b73801844`. Identical staged inputs produced matching ZIPs; independent dependency resolution reproducibility is not established.
- [Targeted persistence and selected files](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48145469483): 79/79 passed, no skips.
- [History and category projection](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48139786138): 81/81 passed, no skips.
- [V86 full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48110303190): predecessor qualification; 1,075 discovered on each platform; Linux 992 passed, 83 skipped; Windows 967 passed, 108 skipped.
- The clean release branch initially matched 532 expected candidate blobs; temporary qualification workflows and one unverified local evidence file were excluded. Documentation changes follow this comparison; runtime changes require a fresh gate.

## Integrated capabilities

The Windows endpoint service runs under a dedicated virtual identity, with explicitly provisioned DPAPI-protected keys, a private state directory, separately keyed local journal anchors and an exclusive writer lease. Its read-only observations cover process behavior, selected-process TCP candidates, aggregate host TCP, authentication log metadata, installed Bastion code integrity, machine Run/RunOnce entries, selected service registry fields and accessible scheduled-task definitions. The initial persistence reference is keyed and pinned by two local authenticated checkpoints. Provisioning projects the explicitly authorized final configuration of Bastion itself; runtime observations do not normalize unexpected changes.

The separate read-only dashboard shows source states and up to 20 retained alert summaries; it is not a privileged administration interface, and its local status projection is not independently authenticated evidence. No raw sensor payloads or keys are exported by the projection.

The explicitly scoped external-file monitor is a standalone experimental module, not an installed-service sensor. It requires trusted reference digests and stable trusted parent directories.

## Limits and deployment gate

- Snapshot comparisons are not continuous coverage; short-lived changes may be missed. Task enumeration is permission-filtered. Process and network co-occurrence do not establish causation.
- The initial reference is an observation, not proof of a clean machine. Legitimate updates may produce review alerts. No automatic reference reset or repair.
- A coordinated rollback of all trusted local stores, or privileged compromise of the monitor/keys, is outside the local guarantee. A physical independent witness is not qualified.
- Existing scoped enforcement remains restricted to its admitted application, owned worker and managed connector; no host-wide autonomous blocking, arbitrary process termination, or kernel-level protection is claimed.
- Native Windows Server CI does not establish production readiness on Windows desktop fleets. The ZIP is unsigned, and dependency provenance, signed releases, safe upgrades, sustained performance, and field effectiveness need further qualification.
- Do not claim effectiveness against ARTEX, real malware or future AI agents from these synthetic tests. Use only authorized isolated evaluation environments.

Publication requires completed Windows and Linux regression, recorded exclusions and failures, a verified release tree, and an explicit preview designation. Package metadata is `0.87.0a1`, separately qualified by the final package run. The full regression predates this metadata-only change. No commercial license or registry publication is implied.
