# Bastion — Windows operator guide (V1.00 candidate)

Experimental unsigned software for authorized isolated evaluation, not a production-certified endpoint product. Windows Server 2025 hosted-runner tests are not proof of support on every Windows 10/11 machine.

## Install from a verified preview

1. Obtain the release ZIP and its SHA-256 through a trusted release channel. Compare using PowerShell `Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Lab\Bastion-preview.zip'`. Do not trust a digest downloaded from an untrusted installation.
2. Extract into a new, trusted lab directory. Use a trusted machine-wide CPython compatible with the staged native dependencies. Run the installer only from the verified archive, with the absolute staged packages and manifest paths and independently acquired manifest pin.
3. Explicitly choose whether to grant a read-only status projection to a designated account using `--status-reader-sid`. Without access, the dashboard must report unavailable; do not loosen the service's audit, key or data ACLs.

The installer entry point is `deploy/windows/install_endpoint.py` with mode `install`. Required arguments: `--staged-packages`, `--manifest`, `--manifest-sha256`, `--confirm-trusted-staging`. Optional `--auto-start` and protected policy arguments are explicit operator decisions. Do not install over existing evidence blindly.

## Use the dashboard

Launch installed `code/endpoint_dashboard.py` with the trusted interpreter using `-I -B`, as an ordinary authorized reader. The dashboard does not request elevation or control the service.

Select **Configure trusted references**. Enter the absolute policy path and independently obtained policy SHA-256, or the distribution directory, trusted manifest file and independently obtained manifest SHA-256. Both groups can be configured together or separately. A configured reference cannot be replaced within the same session. No automatic enrollment or repair. References are not persisted by the dashboard.

For the release's **packages.manifest.json**, the corresponding observed directory is the installed **code/packages** directory, not the entire code directory. The install-time full-code manifest is a distinct scope. A digest generated from the currently observed installation is not independent evidence of integrity.

Equivalent launch arguments are `--policy-path`, `--policy-sha256`, `--distribution-root`, `--manifest-path`, `--manifest-sha256`. The graphical interface does not expose credentials or raw audit data.

## Interpret the observations

| Display | Meaning |
|---|---|
| Not configured | No explicit trusted reference supplied |
| Not observed | Reference configured, no completed check |
| Matched | Sampled bytes matched the supplied reference, not proof of continuous protection |
| Changed / Missing | Current mismatch or missing policy; investigate |
| Unavailable | Check failed, exceeded budget or returned invalid data; do not assume safety |

Each refresh has independent service, policy and distribution worker slots. Service and policy results have a five-second acceptance budget; distribution has ten seconds. Results may appear separately. A late worker cannot publish into a newer generation; a stuck worker is not forcibly terminated and prevents additional workers for that source until it exits. An unavailable result does not erase a known historical fault in the underlying watcher. Polling can miss transient changes.

## Respond and retain evidence

Keep independent reference material and evidence outside the observed installation under trusted access controls. Do not regenerate references just to clear a warning. Investigate unexpected changes offline. The dashboard cannot authorize restoration or restart. The read-only recovery preflight is a separate API, and authenticated journal anchoring requires explicitly provisioned trusted storage. No automatic containment of arbitrary applications or host-wide blocking.

The installer mode `unregister` removes the service while retaining its data and reader permissions. Review and retain those data under the applicable retention policy.

The V1.00 candidate is not a public release until its exact package and full regression gates pass.
