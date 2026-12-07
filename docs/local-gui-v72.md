# V0.72 — offline desktop administration

Linux alpha for an existing encrypted admin-enabled local sample state. Install the reviewed package in a virtual environment and ensure the interpreter has Tkinter and a local graphical display. Tk is an optional operating-system dependency.

```sh
bastion-gui /path/to/private-state
```

Use --external-witness /path/to/checkpoint if required. Stop the service first. The existing exclusive state lock refuses concurrent operations. No network administration, provisioning, automatic migration or system service control.

Select an actor explicitly. Enter a TTL from 1 to 300 seconds for containment, or the exact current revision for release. Mutations require confirmation and every action requests the vault passphrase. Existing protected-actor policy and audited token operations remain in force. Token export is deliberately omitted. No persistent unlocked GUI session; no guarantee of memory zeroization. Only known result fields are displayed; uncertain outcomes require verification rather than blind retry. Operations are synchronous, so the window may temporarily be unresponsive.

Qualification: initial run stopped at missing tkinter, before any tests. Corrected workflow alone added python3-tk, xvfb and xauth in the ephemeral runner; product files unchanged. On Linux Python 3.14.4 / Tk 8.6 under Xvfb, 9 UI tests and 18 existing admin/token tests passed. Actual widgets invoked real storage operations; confirmation and secret dialogs were substituted in tests. Installed CLI help passed. No physical desktop or interactive dialog testing, visual usability audit, Windows qualification, full regression or production deployment. No real ARTEX efficacy established.
