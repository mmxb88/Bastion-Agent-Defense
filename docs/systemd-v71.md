# V0.71 — systemd integration template (Linux alpha)

This optional system-level unit is a deployment candidate, not an installed or production-qualified service. It targets a dedicated non-root bastion account and group, a root-managed Python environment at /opt/bastion/venv, and an explicitly initialized supervised state at /var/lib/bastion/state. Review all paths, account ownership and local systemd support before installation. Never overwrite an existing deployment or state. Do not run the launcher as root.

## Manual deployment outline

1. On a supported systemd Linux host, an administrator provisions a dedicated unprivileged bastion account/group, a root-managed virtual environment at /opt/bastion/venv, and installs the reviewed package from this repository into it. Create /var/lib/bastion with mode 0700 and ownership bastion:bastion.
2. As the bastion account, initialize a new supervised state using the installed bastion-local command:

   ```sh
   sudo -u bastion /opt/bastion/venv/bin/bastion-local init /var/lib/bastion/state --supervised
   ```

   Choose a strong unique passphrase that also satisfies the single-line credential adapter. Do not store it in command-line arguments, environment values, or plaintext configuration.
3. Use the host's systemd-creds encrypt command with credential name bastion-passphrase and the same passphrase provided through a trusted private stdin pipe. Store only the encrypted credential at /etc/credstore.encrypted/bastion-passphrase under administrator-only permissions. For example, on Bash, after creating a private credential directory and authenticating sudo, with shell tracing disabled:

   ```sh
   sudo -v
   sudo install -d -m 0700 /etc/credstore.encrypted
   # Do not overwrite an existing credential.
   if sudo test -e /etc/credstore.encrypted/bastion-passphrase; then
       printf '%s\n' 'Existing credential: stop and review.'
   else
       set +x
       read -r -s -p 'Bastion passphrase: ' secret
       printf '\n'
       printf '%s' "$secret" | sudo systemd-creds encrypt --name=bastion-passphrase - /etc/credstore.encrypted/bastion-passphrase
       unset secret
   fi
   ```

   Review the command's exit status and credential permissions before proceeding. Host encryption, TPM availability, recoverability and migration constraints depend on the host and systemd configuration. The supplied unit uses LoadCredentialEncrypted and does not fall back to an unencrypted credential source.
4. Review deploy/systemd/bastion.service, verify the executable and state paths, then install the unit under /etc/systemd/system/ only on explicit administrator approval. Run systemd-analyze verify before daemon-reload and a controlled test start. Review journalctl -u bastion.service and perform an orderly stop. Enable at boot only after live host qualification. No automatic install or enable script is supplied.

The adapter reads only the fixed bastion-passphrase file from CREDENTIALS_DIRECTORY, rejects symlinks, non-regular files, excessive lengths, group/world permissions and embedded line separators/NUL. It passes the secret in memory to the existing foreground supervisor. The supervisor passes a fresh health key and the passphrase through a private child pipe. No secret is printed by the adapter. systemd may make decrypted credentials available to the service account at runtime; this is not protection against compromise of that account, privileged host access or process memory.

The unit sets Restart=no to avoid competing automatic restart loops, KillMode=mixed for supervisor-first shutdown, a dedicated state directory, a restrictive umask, no core dumps, no new privileges, an empty capability bounding set and several filesystem/kernel restrictions. The listener remains loopback-only. These unit directives are configuration, not a demonstrated sandbox guarantee. Type=simple does not establish service-manager readiness. The template does not include an external witness path; a customized unit would need the explicit path and appropriate writable access. Manual initial starts still do not consume the automatic replacement budget. No live systemd launch, systemd credential decryption, reboot, actual dedicated-account provisioning, external witness with unit restrictions, or hardware-backed credential mode has been qualified.

References: official systemd.exec(5), systemd-creds(1), systemd.service(5), systemd.kill(5):
https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html
https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html

Qualification: initial CI failed one fixture because a non-root runner could not rewrite a deliberately read-only file; only the test fixture was corrected. Corrected candidate passed 14/14 targeted tests (8 new, 6 existing) under non-root Linux Python 3.14.4. The actual adapter process started the supervised child, refused unauthenticated HTTP and stopped on SIGTERM. Wrong secret left state byte-identical. The installed console help succeeded. systemd-analyze 259 verified the unit with only its executable path substituted for the CI virtual environment; Restart=no and KillMode=mixed were explicitly checked. No actual systemd manager start was attempted. Two Actions runs (first failed, second succeeded), no full regression rerun or deployment. No Windows or real ARTEX qualification.
