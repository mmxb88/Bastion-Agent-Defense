# v0.46 — synthetic behavioral characterization

An offline, observation-only benchmark compares the short Correlator, short plus per-actor Horizon, and short plus distributed Horizon. Any accepted signal counts as review; it does not count as containment or an attack blocked. Six benign and six hostile scenario families are author-labeled. Ten variants change only identity names and absolute timestamps per family; they are not independent observations. This is a diagnostic fixture, not an adaptive adversary, external benchmark or estimate of real-world efficacy.

Results on 120 synthetic cases (60 per label):
| Mode | TP | FP | TN | FN | Lost |
| --- | ---: | ---: | ---: | ---: | ---: |
| Short | 20 | 20 | 40 | 40 | 0 |
| Short + actor Horizon | 30 | 30 | 30 | 30 | 0 |
| Short + distributed Horizon | 40 | 30 | 30 | 20 | 0 |

The long-distributed mode improves sensitivity but still flags half the benign fixtures. Do not claim production effectiveness or tune and evaluate on this same fixture as if it were an independent holdout. Next: independently labeled validation families and review-tier calibration, with visibility loss measured separately. No enforcement changes.

Local Python 3.13.5; no GitHub Actions. The direct Git fetch was unavailable due to DNS, so detector modules were reconstructed from connector text. Both detector module Git blob IDs matched main. The containment dependency was reconstructed from returned text; its complete file hash differed from the reported Git blob ID, so exact checkout equivalence is not established, although Horizon uses only the identical _identifier function. No full regression was rerun. The preceding V45 484-test run remains the last full qualification.
