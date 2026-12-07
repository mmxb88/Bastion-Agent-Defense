# V0.69 — externally retained administrative checkpoint

New encrypted sample states may provision a third authenticated checkpoint outside the main state directory. Use a trusted, private, existing parent directory on separately retained storage. The external checkpoint file itself must not exist at initialization. Example on Linux, from the activated virtual environment:

```sh
bastion-local init ./private-state --external-witness /trusted/private/checkpoint
bastion-local verify ./private-state --external-witness /trusted/private/checkpoint
bastion-local token-renew ./private-state --actor allowed --external-witness /trusted/private/checkpoint
bastion-local serve ./private-state --external-witness /trusted/private/checkpoint
```

The example path is illustrative and must be replaced by a real private location. The external option is required on every subsequent command for such a state, including rekey and administration. The vault contains a dedicated random authentication key. The external file and its parent are checked for owner-only access; symbolic path aliases and paths inside the main state directory are refused. Existing states remain supported without this option; no migration to the three-checkpoint profile is provided. Never reinitialize existing evidence to enable the feature.

All three administrative checkpoints must agree before and after every administrative journal advance. The external checkpoint advances first; then the existing local witness and primary advance. Partial advancement is an error and must not be automatically reconciled. The mechanism protects the witnessed administrative history and hence V68 token commitments; it does not extend all other storage streams to the third checkpoint. A coordinated restore of the main state is detected if the current external checkpoint is retained. Restoring all copies together remains outside the guarantee; a negative test demonstrates this limitation. No remote witness service, separate machine, hardware monotonic counter, or physically independent disk was qualified. The path is supplied by a trusted operator; the software cannot determine whether the selected file represents the latest independently retained state. A copied old authenticated checkpoint can be used to roll back together with matching local copies. Keep the external storage independently protected and exclude it from main-state rollback procedures.

Qualification: 65/65 targeted tests, including 9 new tests (one explicit negative threat-model test) and 56 existing tests. Linux Python 3.14.4, cryptography 46.0.4. One GitHub Actions run because local Git retrieval failed DNS resolution. The full suite was not rerun. No external deployment, Windows qualification or actual ARTEX validation.
