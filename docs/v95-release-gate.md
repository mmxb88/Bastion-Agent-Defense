# V0.95 qualification

Experimental unsigned Windows alpha, isolated authorized evaluation only. The release source is `c29a3963ec6545fc9b2a8a194b6bc992a05affa6`.

- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48364106470): Windows 1,290 discovered, 1,181 passed, 109 skipped; Linux 1,290 discovered, 1,194 passed, 96 skipped. Zero failures, errors or expected failures.
- [Exact package and native lifecycle](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48364113245): 24 installed-stage tests passed, repeat archive identical from identical staged dependencies, three native Windows SCM jobs passed.
- [Retained artifact](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48364113245/artifacts/16313052367): outer digest `54bb63982c74188a426c9a476c678545500514a19320af8ba2c6ea2ccaf62f1d`.
- Inner ZIP: Bastion-V95-Windows-preview.zip, 4,524,608 bytes, SHA-256 `e91ac78f3940b63d2a05503a1b3ccee4cf6b9fad8ec9aca34784c21ae5984207`.
- Manifest SHA-256: `2b9cfded42a0208a33c456f062153465310a6d6283c03e1683611a9b1d1905f3`.

Status publication rechecks expected ACL profiles before writing, before replacement and afterward. Path-based checks require trusted parents; a post-replacement failure cannot undo publication. Observer rejects invalid SCM states and late samples; it cannot interrupt blocked native I/O. The dashboard tracks session interruptions; an optional separate operator process records bounded JSONL sessions with exclusive creation and per-record flush. This journal is unauthenticated, requires a trusted private output directory, is not independently tamper resistant, and is not continuous coverage. No automatic start, restart, enforcement, or demonstrated ARTEX-specific efficacy.

Publication requires exact source ancestry, reviewed non-runtime delta and public download verification.
