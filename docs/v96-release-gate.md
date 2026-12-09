# V0.96 experimental alpha qualification

Exact source: `8a8edf87281ad99f1e3f70c866a7f71def296e26`.

- [Full regression](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48370228385): Windows 1,309 discovered, 1,200 passed, 109 skipped; Linux 1,309 discovered, 1,213 passed, 96 skipped; zero failures/errors. Initial discovery gate corrected from 1,306 to 1,309 without source or assertion changes.
- [Native archive](https://github.com/mmxb88/Bastion-Agent-Defense/actions/runs/48370033375): 24 installed-stage tests and three native lifecycle jobs passed. Repeat archive identical from the same staged dependencies.
- Artifact 16316946811, wrapper SHA-256 `af836e8760e3761e850989818e04a6b0caa53f2c669dd6a1581e320125f8f20d`.
- Inner ZIP Bastion-V96-Windows-preview.zip, 4,525,329 bytes, SHA-256 `f5050e86b054de3ca8b2f765b85c96de90d974a2d8655ace750648d8b855efd2`.
- Manifest SHA-256 `3b45de2f4bee4b1078a87c4722eb414b725d9dbd7c67171b5da338ed99376d68`.

New combinations require independent valid observations and a collection cycle of no more than ten seconds. No causal attribution or event-order inference. Protected-file combined signals are deduplicated per global drift episode, not per file; independent alerts remain. Uncertain timing cannot lower triage to observation. Calibration is synthetic, not a measured real-world false-positive rate. No new automatic confinement, network blocking or demonstrated ARTEX-specific efficacy. Unsigned alpha for isolated authorized evaluation.
