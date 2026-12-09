# Bastion Agent Defense

Experimental, vendor-independent defensive controls against automated abuse, including AI-orchestrated attacks. Founder: Maher Daoud-Brikci.

## V0.98 — Independent defense integrity (qualified alpha candidate)

Independent observer detects snapshot regressions, optionally anchors journal bytes to a separately retained authenticated checkpoint, checks independently pinned policy and distribution contents, and provides read-only recovery assessment. No automatic repair, restart, continuous coverage or attack attribution. [Qualification and limitations](docs/v98-release-gate.md).

## V0.97 — Scoped containment safety (published alpha)

Strengthens signed approval gates, verifies native owned-worker restrictions and restores them after verified expiry. Optional authenticated transition audit, retained-handle critical-process checks and opt-in disconnection of managed loopback TCP sockets. No arbitrary process action or host-wide firewall enforcement. [Qualification and limitations](docs/v97-release-gate.md).

## V0.96 — Behavioral correlation (published alpha)

Correlates independently observed process activity, persistence changes, network review and protected-file drift. Suppresses repeated combined signals within a drift episode without removing independent findings. New combined observations require a valid collection cycle of at most ten seconds. This is cooccurrence, not causal attribution or proof of an AI attack. Full qualification: [V0.96 evidence](docs/v96-release-gate.md).

## V0.95 — Observation continuity (published alpha)

Revalidates status permissions during publication, rejects uncertain SCM observations, tracks interruptions in the dashboard, and provides an opt-in separate observer with a durable local session journal. The journal is unauthenticated and does not establish continuous coverage. Full Windows and Linux regressions, staged tests and three native lifecycle gates passed. [Qualification and limits](docs/v95-release-gate.md).

## V0.94 — Protected policy timing (candidate)

The file integrity observation budget covers policy verification and root validation before reading protected files. Late nominal matches are withheld while confirmed critical drift survives timing uncertainty. Policy faults remain latched.

Targeted qualification passed all 82 Windows and Linux tests. Corrected full regression passed 1,159 Windows tests and 1,173 Linux tests (109 and 95 conditional skips, respectively), with zero failures or errors. Twelve staged tests and three native Windows lifecycle gates passed on the corrected reproducible archive. [V0.94 published alpha](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.94.0-alpha.1). [Qualification evidence and limitations](docs/v94-release-gate.md).

## V0.93 — Evidence freshness (qualified alpha preview)

Cached task reference drift stays visible and retained without being confused with a new observation. New persistence cooccurrence signals require fresh changes. Direct status reads reject over-budget observations and uncertain running service identities.

Targeted qualification passed 47 tests across Windows and Linux, with three conditional skips. Linux full regression passed 1,168 tests (95 conditional skips); all three native Windows lifecycle jobs passed on the reproducible candidate archive. Full Windows regression passed 1,154 tests (109 conditional skips), with zero failures or errors on both platforms. The [V0.93 release location](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.93.0-alpha.1) is designated for exact-byte publication. [Qualification evidence and limitations](docs/v93-release-gate.md).

## V0.92 — Service lifecycle resilience (qualified alpha preview)

Bastion applies a shared startup deadline to persistent state acquisition, review construction and sensor admission. Late nominal observations cannot be admitted as current. Confirmed degraded reports retain their alert delivery, while SCM fault cleanup reports the transition out of the running state.

Targeted qualification passed 42 tests per platform (one conditional skip each). A reproducible Windows candidate has been built. Linux full regression passed 1,163 tests (95 conditional skips); all three native Windows lifecycle scenarios passed on the exact archive. Clean source verification passed for 543 entries. Full Windows regression passed 1,149 tests (109 conditional skips), with zero failures or errors on both platforms. [V0.92 distribution and checksums](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.92.0-alpha.1) is the designated permanent release location. [Qualification evidence and limitations](docs/v92-release-gate.md).

## V0.91 — Partial observation resilience (qualified alpha preview)

Preserve newly confirmed process activity and independently authenticated persistence changes when a sensor fails, without claiming continuous coverage or attributing malicious intent. Expired or invalid observations remain excluded, and previously consumed activity is not repeated by an empty terminal drain. Persistence reference provisioning remains complete and both existing anchors are verified.

The corrected candidate passed 1,151 Linux regression tests (95 conditional skips), 12 installed-stage calibration tests, and all three native Windows lifecycle scenarios on one reproducible archive. Full Windows regression passed (1,137 tests, 109 conditional skips), with zero failures or errors on both platforms. [V0.91 distribution and checksums](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.91.0-alpha.1) is the designated permanent release location. [Qualification evidence and limitations](docs/v91-release-gate.md).

## V0.90 — Resilient endpoint observation (qualified alpha preview)

Bastion strengthens the reliability of local endpoint observation when sensors stop responding or return incomplete results. An independent process watchdog detects prolonged sampling gaps even without consumer polling. The operator dashboard rejects stale observations, file review stops admitting additional files after timing uncertainty, and confirmed integrity drift retains its alert priority.

- Independent process watchdog, bounded shutdown and explicit startup failures.
- Preserved accepted process observations and authenticated urgent alerts on visibility loss.
- Intermediate protected-file timing checks and retained confirmed code-integrity findings.
- 193 successful targeted test executions across Windows and Linux; Linux full regression passed (1,137 tests, 95 conditional skips). All three native Windows lifecycle scenarios passed on the identical archive. Full Windows regression passed (1,123 tests, 109 conditional skips), zero failures or errors on both platforms.

[Qualification evidence and limitations](docs/v90-release-gate.md). [V0.90 distribution and checksums](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.90.0-alpha.1) are the designated permanent release location. The watchdog cannot forcibly cancel blocked native I/O; no additional host-wide containment or demonstrated real-attack efficacy is claimed.

## V0.89 — Critical configuration integrity (qualified alpha preview)

Bastion now distinguishes ordinary monitored files from administrator-designated critical configurations using an independently pinned policy. Confirmed changes or deletion of critical files generate urgent review and retained evidence, including changes that persist across a service restart. Schema 1 policies remain compatible.

- Confirmed loss of a nested directory is reported as missing selected files; unsupported path shapes remain unavailable observations.
- Confirmed anomalies are preserved when a later observation timing or policy fault occurs.
- The exact Windows x64 CPython 3.12 candidate passed three native installation and integrity scenarios. Full Linux and Windows regression passed (1,124 and 1,110 tests respectively; 95 and 109 conditional skips, zero failures). [V0.89 distribution and checksums](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.89.0-alpha.1) are the designated permanent release location.

[Qualification evidence and limitations](docs/v89-release-gate.md). This is an unsigned read-only observation alpha, not automatic remediation, kernel-level protection or proof of ARTEX-specific effectiveness. The previous [V0.88 release](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.88.0-alpha.1) remains available.

## V0.88 — Protected application integrity (qualified alpha preview)

Bastion extends its Windows endpoint observation service to monitor explicitly selected files belonging to external applications. An administrator supplies the approved policy and trusted SHA-256 reference digests independently of the current endpoint. The service compares observations against those references without automatically accepting changes.

| Capability | Defensive purpose |
| --- | --- |
| Selected application files | Detect observed changes or missing files, including drift persisting across service restarts |
| Policy integrity | Verify the administrator-approved policy before and after each cycle; raise urgent review on integrity failure |
| Authenticated evidence | Retain alert summaries when the journal is available, including after administrator restoration |
| Operator visibility | Nine sensor states, recent alert categories and separate service status |
| Bounded observation | Up to 64 files per policy, 32 MiB per file and 128 MiB reserved reads per cycle |

**Qualification status:** the same Windows preview archive passed both native code-integrity and policy-integrity scenarios. Linux full regression passed after a test-fixture cleanup (1,114 passed, 95 conditional skips, zero failures or errors); Windows full regression also passed (1,100 passed, 109 conditional skips, zero failures or errors). The clean release tree verification passed (536 entries). [V0.88 distribution and checksums](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.88.0-alpha.1) are available once permanent publication completes; [V0.87](https://github.com/mmxb88/Bastion-Agent-Defense/releases/tag/v0.87.0-alpha.1) remains the previous published preview.

[Qualification record and limitations](docs/v88-release-gate.md)

This is read-only file observation, not automatic repair, kernel-level protection or host-wide blocking. Snapshot polling can miss transient changes; the selected-file sensor assumes trusted parent directories. No specific effectiveness against ARTEX or live malware has been established. Unsigned alpha; authorized isolated evaluation only.

## V0.87 — Windows endpoint defense source preview

Bastion combines local defensive enforcement, behavior observation and tamper-evident security evidence. V0.87 extends the qualified V0.85 source milestone with an installable Windows service, a dedicated low-privilege identity, persistent configuration references and an operator dashboard.

| Capability | Scope |
| --- | --- |
| Endpoint observation | Process behavior, TCP connections, authentication metadata |
| Persistence review | Machine startup registry, service configuration, accessible scheduled tasks |
| Integrity | Installed Bastion code and anchored configuration references across restarts |
| Evidence | Authenticated alert summaries, DPAPI-protected keys, separate local checkpoints |
| Operator interface | Read-only status, individual sensor states and recent alert categories |
| Scoped enforcement | Existing admitted application, owned worker and managed connector only |

**Qualification status:** Linux regression passed (1,094 of 1,189 discovered; 95 conditional skips). Native Windows installation and restart qualification passed separately. Windows regression passed (1,080 of 1,189 discovered; 109 conditional skips). The final package version 0.87.0a1 passed native installation separately. The standalone selected-file integrity module is not yet a permanent endpoint sensor.

[Qualification and limitations](docs/v87-release-gate.md) · [V0.85 baseline](docs/v85-release-gate.md) · [Security reporting](SECURITY.md)

**Evaluation only:** Bastion is not a replacement for EDR, antivirus, patching or MFA. It does not establish attacker identity, guarantee host-wide protection, or claim validated effectiveness against real malware or ARTEX. The current Windows artifact is unsigned. [Qualified Windows ZIP (temporary CI artifact)](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48149968288/artifacts/16209918848).

## v0.2.0-alpha

- Bounded, thread-safe, process-local rate limiting and WSGI reference enforcement.
- Observation-only correlation of typed security events from trusted collectors across actors and event categories per asset.
- Explicit telemetry saturation signal and bounded receipt-time window.
- Python standard library only; Python 3.10+ intended.

Run locally: `python -m unittest discover -s tests -v`.

## Security boundaries

No attack attribution, offensive automation or automatic correlation-based host enforcement. Persistent evidence and configuration references are supported in the qualified profiles; physical independence of local witnesses and multi-node endpoint coordination are not established. Client forwarding headers are not trusted. Behind a proxy, configure a trusted transport boundary; REMOTE_ADDR may be the proxy. Collectors must authenticate sources and deduplicate events upstream. Thresholds are provisional. Global throttling and peer capacity can deny legitimate service. Process-local state resets on restart. A decoy event is a signal, not proof of hostile intent.

Synthetic tests are not evidence of efficacy against ARTEX or future AI agents. Not production-ready; use only in isolated authorized labs. Does not replace patching, MFA, least privilege, WAF, EDR or backups.

## Roadmap

1. Scoped, reversible containment with operator approval and expiry.
2. Authenticated telemetry adapters, isolation and egress controls through established security systems.
3. Independent replay qualification: precision, recall, false positives, latency, overload and held-out scenarios.
4. Multi-node state, signed releases and safe updates.

### Licensing and availability

Copyright © 2026 Maher Daoud Brikci. All rights reserved except as expressly granted or permitted by applicable law or GitHub's terms. The public repository is a technical showcase and does not grant an open-source license to Bastion. A paid commercial license is planned; commercial distribution, pricing and purchase are not yet available. Existing third-party licenses and any rights previously granted are unaffected.

## v0.3.0-alpha — containment decision engine

Operator-approved exact-scope temporary decisions, protected identities, bounded state, expiry and revision-matched revocation. See [design and limitations](docs/containment-v03.md) and [local test evidence](evidence/v03-local.txt). Not yet integrated with request enforcement; authentication and authorization remain external.

## v0.4.0-alpha — request enforcement

Reference WSGI containment gate for authenticated routes. Rejects contained scopes before the application; fails closed on backend errors. Trusted upstream authentication and operator authorization remain external. See [design and limits](docs/enforcement-v04.md) and [local test evidence](evidence/v04-local.txt).

## v0.5.0-alpha — local administrative authentication

HMAC-authenticated exact-scope administrative commands with asset/operation permissions, expiry and process-local anti-replay. No remote listener or durable replay protection. See [design and limits](docs/admin-v05.md) and [test evidence](evidence/v05-local.txt).

## v0.6.0-alpha — authenticated local audit

Persistent SQLite audit chain with HMAC-SHA-256 and externally retained checkpoints. Credential repr hides secret values. Not automatically wired into Admin; durable anti-replay deferred. See [design and limitations](docs/audit-v06.md) and [test evidence](evidence/v06-local.txt).

## v0.7.0-alpha — persistent replay protection

Optional SQLite-backed nonce reservation, clock rollback detection and fail-closed administration on store loss. See [design and limits](docs/replay-v07.md) and [local evidence](evidence/v07-local.txt).

## v0.8.0-alpha — durable containment

Optional SQLite backend persists scopes and revision counters across reopening. New credentials and audience required when creating a replacement store. See [design and limits](docs/durable-v08.md) and [local evidence](evidence/v08-local.txt).

## v0.9.0-alpha — offline integrity checkpoints

Authenticated exact-byte configuration and snapshot checkpoints bound to instance, purpose and independently trusted generation. Not integrated into startup or recovery. See [design and limits](docs/integrity-v09.md) and [local evidence](evidence/v09-local.txt).

## v0.10.0-alpha — authenticated startup

Strict authenticated configuration loader and reference WSGI factory reopening existing durable containment. See [design and limits](docs/startup-v10.md) and [local evidence](evidence/v10-local.txt).

## v0.11.0-alpha — request-time integrity watchdog

Optional monitored startup pins authenticated configuration bytes and latches on observed configuration changes or read failures. See [design and limitations](docs/watchdog-v11.md) and [local evidence](evidence/v11-local.txt).

## v0.12.0-alpha — administrative audit integration

Optional intent/result journaling for authenticated administrative operations with an external checkpoint contract and explicit uncertainty on post-effect logging failure. See [design and limits](docs/admin-journal-v12.md) and [local test evidence](evidence/v12-local.txt).

## v0.13.0-alpha — loopback HTTP qualification

Eight real loopback HTTP integration tests using synthetic identities, temporary SQLite state and the existing startup/watchdog/enforcement stack. See [scope and limitations](docs/http-lab-v13.md) and [local evidence](evidence/v13-local.txt).

## v0.14.0-alpha — independent readiness probe

Passive subprocess/loopback readiness probe tested with real synthetic child processes; test resource warnings corrected. See [design and limitations](docs/supervisor-v14.md) and [local evidence](evidence/v14-local.txt).

## v0.15.0-alpha — authenticated local readiness

Challenge-bound HMAC request and response authentication with a dedicated loopback health endpoint. Lab readiness checks actual configuration watchdog and containment backend. See [design and limitations](docs/health-v15.md) and [local evidence](evidence/v15-local.txt).

## v0.16.0-alpha — bounded health admission

Optional authenticated freshness, replay reservation and concurrency guard for dedicated local readiness. See [design and limits](docs/health-guard-v16.md) and [local test evidence](evidence/v16-local.txt).

## v0.17.0-alpha — availability characterization

Three bounded real loopback HTTP workloads quantify legitimate access and reproduce a shared-peer collateral denial limitation. This is characterization, not a mitigation. See [findings and limits](docs/availability-v17.md) and [local evidence](evidence/v17-local.txt).

## v0.18.0-alpha — split admission budgets

Opt-in authenticated schema 2 separates post-containment actor budgets from coarse peer/global admission. The shared-peer scenario improves with a raised peer ceiling; full transport exhaustion still denies legitimate traffic. See [design and limits](docs/split-budget-v18.md) and [local evidence](evidence/v18-local.txt).

## v0.19.0-alpha — application concurrency reserve

Optional standalone WSGI admission gate with bounded in-flight application work and explicitly trusted reserve access. Not wired into authenticated startup. See [design and limits](docs/concurrency-v19.md) and [local evidence](evidence/v19-local.txt).

## v0.20.0-alpha — authenticated concurrency reserve

Opt-in schema 3 integrates application concurrency and reserve settings into authenticated startup, with real loopback HTTP qualification. See [design and limits](docs/reserve-v20.md) and [local evidence](evidence/v20-local.txt).

## v0.21.0-alpha — observation-only behavioral triage

Two review tiers and an explicit degraded-visibility state. Twelve labeled synthetic scenarios characterize false positives and missed detections without automatic enforcement. See [design and limits](docs/triage-v21.md) and [local evidence](evidence/v21-local.txt).

## v0.22.0-alpha — authenticated telemetry admission

Optional local typed telemetry adapter with collector permissions, HMAC authentication, freshness, bounded deduplication and observation-only triage. See [design and limits](docs/telemetry-v22.md) and [local evidence](evidence/v22-local.txt).

## v0.23.0-alpha — observed containment denials

Optional authenticated telemetry collection directly from confirmed containment decisions, with bounded loss counters and real loopback HTTP qualification. See [design and limits](docs/denial-collector-v23.md) and [local evidence](evidence/v23-local.txt).

## v0.24.0-alpha — bounded asynchronous denial collection

Optional bounded delivery queue separates containment decisions from downstream telemetry ingestion and exposes losses. See [design and limits](docs/queued-denials-v24.md) and [local evidence](evidence/v24-local.txt).

## v0.25.0-alpha candidate — passive visibility monitoring

Standalone monitor for trusted queue and collector snapshots. Fourteen new isolated tests passed; the complete regression suite and live integration are pending. See [design and limits](docs/visibility-v25.md) and [local evidence](evidence/v25-local.txt).

## v0.26.0-alpha — integrated visibility qualification

All 309 tests passed on the exact qualification candidate, including three new live queue/loopback integration tests. See [scope and limits](docs/visibility-v26.md) and [CI evidence](evidence/v26-ci.txt).

## v0.27.0-alpha — durable incident retention

Optional authenticated incident journal on the asynchronous denial worker. Complete suite: 317 tests passed. See [design and limits](docs/incident-journal-v27.md) and [qualification evidence](evidence/v27-ci.txt).

## v0.28.0-alpha — persistent authenticated checkpoint store

Dedicated SQLite checkpoint anchor with HMAC authentication and atomic compare-and-advance. All 327 tests passed. Coordinated rollback remains a limitation. See [design and limits](docs/checkpoint-store-v28.md) and [qualification evidence](evidence/v28-ci.txt).

## v0.29.0-alpha — witnessed checkpoints

Dual authenticated checkpoint coordination, strict agreement, and rollback characterization. All 337 tests passed, including a negative control documenting coordinated rollback of all three local stores. See [design and limits](docs/witness-v29.md) and [qualification evidence](evidence/v29-ci.txt).

## v0.30.0-alpha — read-only recovery diagnosis

Authenticated offline incident-store diagnosis, without automatic repair. All 350 tests passed. See [design and limits](docs/recovery-v30.md) and [qualification evidence](evidence/v30-ci.txt).

## v0.31.0-alpha — long-window behavioral correlation

Optional authenticated telemetry horizon with bounded persistent-activity and cross-asset signals. All 362 tests passed. See [design and limits](docs/horizon-v31.md) and [qualification evidence](evidence/v31-ci.txt).

## v0.32.0-alpha — horizon fairness and loss visibility

Optional per-actor horizon quota and separate long-window loss reporting. All 372 tests passed. See [design and limits](docs/horizon-fairness-v32.md) and [qualification evidence](evidence/v32-ci.txt).

## v0.33.0-alpha — distributed horizon and asset quotas

Optional long-window distributed correlation and per-asset capacity. All 380 tests passed. Designed eight-scenario characterization measures the recall/false-positive tradeoff. See [design and limits](docs/horizon-distributed-v33.md) and [qualification evidence](evidence/v33-ci.txt).

## v0.34.0-alpha — authenticated horizon snapshots

Optional authenticated history export and restore into a fresh Horizon with downtime expiry and configuration validation. All 393 tests passed. See [design and limits](docs/horizon-snapshot-v34.md) and [qualification evidence](evidence/v34-ci.txt).

## v0.35.0-alpha — durable Horizon snapshot publication

Two-generation SQLite snapshot store with a separately retained anchor and authenticated recovery. All 404 tests passed. See [design and limits](docs/snapshot-store-v35.md) and [qualification evidence](evidence/v35-ci.txt).

## v0.36.0-alpha — supervised periodic Horizon backups

Optional explicitly started periodic backup worker, health reporting and bounded shutdown. All 411 tests passed. See [design and limits](docs/backup-worker-v36.md) and [qualification evidence](evidence/v36-ci.txt).

## v0.37.0-alpha — integrated reference runtime

Authenticated startup, Horizon recovery, bounded denial collection, periodic backup and combined health reporting. All 419 tests passed. See [design and limits](docs/runtime-v37.md) and [qualification evidence](evidence/v37-ci.txt).

## v0.38.0-alpha — process-boundary reference laboratory

Local-only child-process HTTP qualification including forced termination after a committed snapshot and authenticated restoration. All 423 tests passed. See [design and limits](docs/process-lab-v38.md) and [qualification evidence](evidence/v38-ci.txt).

## v0.39.0-alpha — deterministic snapshot interruption qualification

Five new process-termination tests verify recovery and strict rejection of unresolved generations at publication boundaries. All 428 tests passed. See [design and limits](docs/snapshot-crash-v39.md) and [qualification evidence](evidence/v39-ci.txt).

## v0.40.0-alpha — bounded supervised restart

Explicitly polled restart supervisor with security preflight, cooldown, bounded attempts and latched failure. All 437 tests passed. See [design and limits](docs/restart-supervisor-v40.md) and [qualification evidence](evidence/v40-ci.txt).

## v0.41.0-alpha — persistent restart reservations

Optional authenticated restart counter with durable reservation before spawning and strict policy checks. All 447 tests passed. See [design and limits](docs/restart-budget-v41.md) and [qualification evidence](evidence/v41-ci.txt).

## v0.42.0-alpha — persistent first-fault supervisor latch

Optional authenticated, durable first-fault blocking with no reset API. All 457 tests passed. See [design and limits](docs/restart-latch-v42.md) and [qualification evidence](evidence/v42-ci.txt).

## v0.43.0-alpha — authenticated runtime policy

Schema 4 binds Horizon, queue, backup and bootstrap settings to the authenticated startup configuration. All 467 tests passed. See [design and limits](docs/runtime-policy-v43.md) and [qualification evidence](evidence/v43-ci.txt).

## v0.44.0-alpha — authenticated supervisor policy

Schema 5 authenticates supervisor settings; strict supervisor construction requires durable budget and latch and fresh authenticated readiness. Corrects a schema 4 concurrency enforcement regression. All 479 tests passed. See [design and limits](docs/supervisor-policy-v44.md) and [qualification evidence](evidence/v44-ci.txt).

## v0.45.0-alpha — combined runtime and supervisor qualification

Authenticated combined readiness and local process-boundary tests with schema 5, durable restart budget and latch. All 484 tests passed. See [design and limits](docs/combined-runtime-v45.md) and [qualification evidence](evidence/v45-ci.txt).

## v0.46 — synthetic behavioral characterization

Local diagnostic benchmark of 12 families and 120 synthetic variants. No production code changes. See [results and limits](docs/behavior-v46.md) and [local evidence](evidence/v46-local.txt).

## v0.47 — synthetic review-tier evaluation

Local comparison on 12 development and 16 validation families. Experimental escalation not adopted due to higher false positives. No runtime changes. See [results and limits](docs/behavior-v47.md) and [local evidence](evidence/v47-local.txt).

## v0.48.0-alpha — authenticated context annotations

Standalone experimental context verifier; preserves the existing review tier. 14 targeted local tests passed. See [design and limitations](docs/context-review-v48.md) and [local evidence](evidence/v48-local.txt).

## v0.49.0-alpha — contextual telemetry adapter

Optional event-bound annotations and conflicting-role reporting without changing base admission or tier. 28 targeted local tests passed. See [design and limitations](docs/context-telemetry-v49.md) and [local evidence](evidence/v49-local.txt).

## v0.50.0-alpha — anchored context evidence retention

Optional authenticated evidence journal preserving base alert tiers. 51 targeted tests passed, including 10 new tests. See [design and limits](docs/context-journal-v50.md) and [qualification evidence](evidence/v50-ci.txt).

## v0.51.0-alpha — experimental context record encryption codec

Standalone AES-256-GCM codec with nine targeted local tests. Existing journals are not yet encrypted. Optional dependency: `requirements-context-crypto.txt`. See [design and limitations](docs/context-cipher-v51.md) and [local evidence](evidence/v51-local.txt).

## v0.52.0-alpha — encrypted context evidence journal

Explicit encrypted stream using AES-256-GCM and anchored HMAC chain. 13 targeted local tests passed. Existing plaintext journals are not migrated. See [design and limits](docs/encrypted-context-journal-v52.md) and [local evidence](evidence/v52-local.txt).

## v0.53.0-alpha — persistent context claim identity protection

Anchored journals reject repeated issuer/claim identifiers across reopen while preserving base alerts. 44 targeted tests passed, including seven new tests. See [design and limits](docs/persistent-context-v53.md) and [qualification evidence](evidence/v53-ci.txt).

## v0.54.0-alpha — append-only encryption key rotation

Optional rotating journal stream supports up to eight staged AES-256 keys and retains historical ciphertext and duplicate checks across epochs. 55 targeted tests passed, including eleven new tests. See [design and limits](docs/context-rotation-v54.md) and [qualification evidence](evidence/v54-ci.txt).

## v0.55.0-alpha — witnessed rotating context evidence

Dedicated rotating encrypted journal requires agreement between two separately keyed checkpoints. 66 targeted tests passed, including eleven new tests and explicit reproduction of the all-stores rollback limitation. See [design and limits](docs/witnessed-context-v55.md) and [qualification evidence](evidence/v55-ci.txt).

## v0.56.0-alpha — optional witnessed context runtime integration

Connects admitted HTTP denials to authenticated contextual annotations and encrypted witnessed storage, with degraded health reporting. 65 targeted tests passed, including seven new tests. See [design and limits](docs/runtime-context-v56.md) and [qualification evidence](evidence/v56-ci.txt).

## v0.57.0-alpha — signed mandatory context policy

Schema 6 binds required witnessed context integration, limits and issuer ACLs to the authenticated configuration. All 592 tests passed, including twelve new tests. See [design and limits](docs/signed-context-v57.md) and [qualification evidence](evidence/v57-ci.txt).

## v0.58 — bounded runtime performance benchmark

Six loopback benchmark repetitions: 768 correct HTTP decisions, zero observed telemetry loss, 192 persisted annotations. No runtime code changes. See [method and limits](docs/runtime-performance-v58.md) and [sample summaries](evidence/v58-results.json).

## v0.59 — witnessed journal scaling benchmark

1024 encrypted records appended and verified after reopen; duplicate rejected. Full-chain scan cost measured separately from checkpoint advancement. See [method and limits](docs/journal-scaling-v59.md) and [measured results](evidence/v59-results.json).

## v0.60.0-alpha — verified identity parsing cache

Preserves per-row authentication, decryption and checkpoint verification; 117 targeted tests passed. Two paired lab runs measured lower append and scan time. See [design and limits](docs/context-cache-v60.md) and [results](evidence/v60-results.json).

## v0.61.0-alpha — autonomous local demonstration

From the checkout, install `requirements-context-crypto.txt` in a virtual environment and run `python -m bastion.demo`. Optional `--serve` starts a temporary loopback-only synthetic service. Three CLI/process tests and a standalone self-test passed. See [quick start and limitations](docs/local-demo-v61.md) and [qualification evidence](evidence/v61-ci.txt).

## v0.62.0-alpha — installable Python distribution

In an activated virtual environment, run `python -m pip install .` then `bastion-demo` from a checkout. Clean wheel build and isolated installation qualified on Linux Python 3.14.4, with 43 exact package files and two successful installed self-tests. See [installation and limitations](docs/install-v62.md) and [qualification evidence](evidence/v62-ci.txt). No registry publication.

## v0.63.0-alpha — persistent local sample

Install from source and use `bastion-local init`, `exercise`, `verify`, or `serve` with a private state directory. Linux-only foreground loopback sample, with persistent witnessed encrypted evidence and exclusive launcher ownership. Eleven targeted tests and installed commands qualified. See [instructions and limitations](docs/persistent-local-v63.md) and [evidence](evidence/v63-ci.txt).

## v0.64.0-alpha — encrypted local credentials

New persistent local samples encrypt credentials at rest using AES-256-GCM and scrypt; explicit legacy plaintext compatibility remains. 21 targeted tests passed. See [vault usage and limitations](docs/credential-vault-v64.md) and [evidence](evidence/v64-ci.txt).

## v0.65.0-alpha — offline vault maintenance

Explicit `bastion-local migrate` and `rekey` preserve the exact credential payload and existing evidence, with checked encrypted staging and interrupted-operation handling. 30 targeted tests passed. See [maintenance guide and limitations](docs/vault-maintenance-v65.md) and [evidence](evidence/v65-ci.txt).

## v0.66.0-alpha — offline local administration

New encrypted sample states support authenticated `status`, `contain` and `release` commands with persistent replay reservation and witnessed administrative audit. 93 targeted tests passed. See [guide and limits](docs/local-admin-v66.md) and [evidence](evidence/v66-ci.txt).

## v0.67.0-alpha — offline local token lifecycle

Admin-enabled encrypted sample states support explicit token status, renewal, revocation and interactive display, with witnessed audit for mutations. 48 targeted tests passed. See [guide and limitations](docs/local-tokens-v67.md) and [evidence](evidence/v67-ci.txt).

## v0.68.0-alpha — witnessed token set binding

Successful V68 token mutations bind the token set to authenticated administrative history. Stale vault restoration with different tokens is rejected when current history is retained. Binding is not retroactive, and coordinated rollback of all local stores remains outside the guarantee. 56 targeted tests passed. See [design and limitations](docs/token-binding-v68.md) and [evidence](evidence/v68-ci.txt).

## v0.69.0-alpha — externally retained administrative checkpoint

New encrypted states can require `--external-witness` outside the main state directory. Coordinated main-state rollback is rejected when the current external administrative checkpoint is retained. 65 targeted tests passed. No physical independence claimed. See [design and limitations](docs/external-checkpoint-v69.md) and [evidence](evidence/v69-ci.txt).

## v0.70.0-alpha — supervised local process lifecycle

New encrypted Linux sample states can opt into `bastion-local init STATE --supervised`, then `bastion-local supervise STATE`. Authenticated readiness, durable two-slot automatic replacement budget and persistent fault latch; 67 targeted tests passed, including real child termination and replacement. See [guide and limitations](docs/local-supervisor-v70.md) and [evidence](evidence/v70-ci.txt).

## v0.71.0-alpha — systemd integration template

Optional non-root Linux service adapter with systemd encrypted credential configuration, existing bounded supervision and `Restart=no`. 14 targeted tests and unit syntax verification passed on the corrected candidate. No live systemd installation qualified. See [deployment outline and limitations](docs/systemd-v71.md) and [evidence](evidence/v71-ci.txt).

## v0.72.0-alpha — offline desktop administration

Optional `bastion-gui STATE` Linux Tk interface with seven existing administrative and verification operations, explicit mutation confirmation and vault authentication. 27 targeted tests passed under Xvfb. See [guide and limitations](docs/local-gui-v72.md) and [evidence](evidence/v72-ci.txt).

## v0.73.0-alpha — native Windows core qualification

Optional `bastion-windows-check` disposable native Windows diagnostic. 87 selected tests passed on Windows Server 2025 AMD64, CPython 3.12.10; persistent Windows service and ACL qualification remain unsupported. See [guide and limits](docs/windows-v73.md) and [evidence](evidence/v73-ci.txt).

## v0.74.0-alpha — native Windows ACL diagnostics

Optional `bastion-windows-acl-check` validates a strict owner/SYSTEM-only DACL and refuses widened permissions, inheritance, hard links and junctions on synthetic temporary fixtures. Seven selected Windows tests passed. Persistent Windows service remains unsupported. See [guide and limits](docs/windows-acl-v74.md) and [evidence](evidence/v74-ci.txt).

## v0.75.0-alpha — Windows storage qualification lab

Optional `bastion-windows-storage-check` validates root ACL at creation and inherited DACLs on four live SQLite file types. 12 selected Windows tests passed; child owner identity did not match the current runner identity. Persistent Windows service remains unsupported. See [guide and limits](docs/windows-storage-v75.md) and [evidence](evidence/v75-ci.txt).

## v0.76.0-alpha — Windows token owner qualification

Optional `bastion-windows-owner-check` in an isolated process verifies explicit default ownership on all four live SQLite file types and restoration of the original process token owner. 14 selected tests passed, plus a distinct-account effective-access experiment on a disposable CI fixture. Persistent Windows service remains unsupported. See [guide and limitations](docs/windows-owner-v76.md) and [evidence](evidence/v76-ci.txt).

## v0.77.0-alpha — persistent synthetic Windows evidence lab

Optional `bastion-windows-evidence init|append|verify STATE` combines strict closed-state ACL/owner checks, a cooperative lock, encrypted vault and witnessed context evidence. 21 selected Windows tests passed. General persistent Windows service remains unsupported. See [guide and limits](docs/windows-evidence-v77.md) and [evidence](evidence/v77-ci.txt).

## V0.78 — interrupted Windows evidence operations

Four native tests passed, covering process lock release, committed evidence survival and refusal of incomplete state. [Evidence](evidence/v78-ci.txt).

## V0.79 — persistent Windows core admission

Four native tests passed, covering persistence across processes and refusal of missing history, residual sidecars and invalid credentials. [Evidence](evidence/v79-ci.txt).

## V0.80 — offline Windows administration

Four native tests passed, covering authenticated containment and release, protected sample actors, replay refusal after reopening stores and preservation on invalid credentials or missing witness. [Evidence](evidence/v80-ci.txt).

## V0.81 — restricted offline Windows SCM preview

Dedicated virtual service identity, protected DPAPI credentials, authenticated persistent core, exclusive cooperative writer, explicit SCM failure for a missing credential, and recovery after abrupt termination of an idle service. Synthetic SQLite ownership and ACLs were verified while DB, rollback journal, WAL and SHM existed. The full active-service contract remains incomplete. [Qualification and limits](docs/v81-release-gate.md).

## Related products by the same author

Independent products by Maher Daoud-Brikci. Each product has its own availability, licensing and qualification boundaries; no integration or shared production assurance is implied.

- [QryptPath](https://mmxb88.github.io/QryptPath/) — Cryptographic inventory review and post-quantum migration planning; local evaluation pilot.
- [CTXVYR](https://ctxvyr-engine.maherdaoudbricki.workers.dev/) — Local-first project context, evidence tracking and context optimization for AI agents; experimental local MCP package.
- [AEVRIX](https://aevrix-vq0b.onrender.com/) — Typed computational language and execution platform for AI agents; public local MCP distribution, proprietary engine development.
- [AxiomFlux](https://axiomflux-demo.cladgiant2.chatgpt.site/en/) — Experimental swap-quote simulation; no wallet required for the public demo.
