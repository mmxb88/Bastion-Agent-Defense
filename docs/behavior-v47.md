# V0.47 — review-tier characterization, candidate not adopted

Local diagnostic comparison of any accepted signal, the existing urgent-review rule reproduced from triage.py, and an experimental urgent rule adding cross-asset Horizon activity. No alert or enforcement code is changed. The development set reuses the 12 V46 families once each. The validation set contains 16 new author-labeled families (8 per label), not independently collected data. Some have similar patterns to the development set; one benign/hostile pair has exactly identical telemetry to expose identifiability limits. No external target, real AI adversary or production workload.

| Set | Mode | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|
| Development | Any review | 4 | 3 | 3 | 2 |
| Development | Current urgent | 1 | 0 | 6 | 5 |
| Development | Candidate urgent | 2 | 0 | 6 | 4 |
| Validation | Any review | 6 | 6 | 2 | 2 |
| Validation | Current urgent | 2 | 1 | 7 | 6 |
| Validation | Candidate urgent | 3 | 2 | 6 | 5 |

Zero rejected observations in both sets. The candidate increases urgent sensitivity from 25% to 37.5% but doubles urgent false positives from 12.5% to 25% in validation. It is not adopted. Urgent-only metrics measure escalation, not whether lower-priority alerts were retained; review is not containment. The identical-trace pair receives identical outcomes and cannot be disambiguated by this telemetry alone. Next: test trusted contextual corroboration without suppressing base alerts or authorizing automatic enforcement.

Local Python 3.13.5, using previous reconstructed modules. Correlator, Horizon and V46 benchmark Git blob hashes match the repository; containment dependency remains different in whole-file hash (only identical _identifier is used). V46 summary was reproduced. No Actions, no full regression; V45 remains last full qualification. Validation families are synthetic and not statistically independent real-world samples.
