# V0.87 — source preview release gate

Status: **candidate; publication blocked pending complete Windows regression.**

## Exact qualification inputs

- Integrated candidate: `c9f6ca9a4e4eff226e3d78eb67254b33fb54e2d5`.
- [Cross-platform regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48146214345): Linux Ubuntu 24.04, 1,189 discovered, 1,094 passed, 95 skipped, zero failures/errors, 112.815 seconds. Windows result pending.
- [Native installed preview](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48143617407): Windows Server 2025, one opt-in installation/restart/unregistration scenario passed in 112.663 seconds, including separate operator access and denial checks, wrong package pin refusal, altered package refusal, and installed code drift retention.
- [Latest qualified preview artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48143617407/artifacts/16208736374): temporary CI artifact, not a signed release. Inner ZIP: 4,456,779 bytes; SHA-256 `4de009b24d743ee1a7655ad4d26df4149c36b883f8c166600ab40e65c168d331`. Two builds from identical staged inputs matched; independent dependency resolution reproducibility is not established. This artifact predates the standalone targeted-file module.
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

Publication requires completed Windows and Linux regression, recorded exclusions and failures, a verified release tree, and an explicit preview designation. Package metadata remains the historical `0.77.0a1` until separately updated and qualified. No commercial license or registry publication is implied.
