# V0.63 — persistent local sample (Linux alpha)

From an activated virtual environment and the repository checkout, install with `python -m pip install .`. Use a new state directory under a trusted private parent:

```sh
bastion-local init ./bastion-state
bastion-local exercise ./bastion-state
bastion-local verify ./bastion-state
bastion-local serve ./bastion-state
```

init is explicit and refuses any existing directory. exercise uses the real loopback listener, submits a signed synthetic context annotation, retains it in the witnessed encrypted journal, drains workers, and publishes a final snapshot on normal shutdown. The synthetic containment is established only at init and expires after 300 seconds; exercise must run before expiry. It does not renew containment. verify validates existing authenticated configuration, snapshot and context journal; it requires the service to be stopped. serve starts a foreground loopback-only sample; Ctrl-C shuts it down normally. The local credential file contains sensitive bearer tokens and keys, not printed by serve. Do not share it. Access the sample with the allowed or contained bearer token from that file. A fixed signed schema 6 sample policy is required. No general application integration or remote administration is exposed by this launcher.

The launcher requires Linux and a trusted local owner/parent directory. Owner-only permissions, regular files, no symlinks for checked state paths, and single-link files are checked at admission. A cooperative flock prevents simultaneous use by launcher processes; it is not a sandbox or protection against an arbitrary process running as the same user. Keys and tokens are stored in cleartext under filesystem access control (not a vault); all checkpoint files reside in the same directory. The config authentication is HMAC, not an asymmetric signature. No physical independence, hostile local-owner protection, power-loss atomicity or arbitrary crash recovery is claimed. The underlying runtime refuses inconsistent/pending state, rather than repairing it. Interrupted provisioning may leave partial state and is never silently reset. No systemd installation, Windows qualification, persistent supervisor, PyPI publication or production deployment. No real ARTEX efficacy established.

One Actions run qualified the exact candidate: eight new persistent-process tests and three existing demo tests passed. The installed console command separately completed init, exercise and verify outside the checkout, recovering one authenticated record and one history event. The earlier full 592-test suite was not rerun. Existing runtime modules unchanged.
