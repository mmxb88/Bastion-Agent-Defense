# v0.21.0-alpha — observation-only behavioral triage

A standalone review prioritizer consumes trusted Correlator observations. It prioritizes decoy contact or coincident distributed and multi-category activity, retains individual signals for ordinary review, and distinguishes rejected observations as degraded visibility. It never initiates enforcement and is not yet wired into a live telemetry collector. It is deterministic, not a trained AI classifier.

Twelve designed synthetic streams (six hostile, six benign) characterize scenario-level review outcomes. Any review: TP=4, FP=4, TN=2, FN=2. Urgent only: TP=2, FP=1, TN=5, FN=4. These are two thresholds of the same triage, not a before/after improvement in overall detection. Identical event streams can represent different ground truth; the input lacks context to distinguish them. A scheduled decoy check can also warrant investigation. Labels are hypothetical, not independently adjudicated. These small chosen fixtures do not estimate real-world precision, recall, false-positive rates or ARTEX efficacy.

Next: authenticated telemetry collection, richer event provenance and maintenance context, held-out evaluation, deduplication, and explicit visibility-degradation handling. Keep enforcement independent of review priority.
