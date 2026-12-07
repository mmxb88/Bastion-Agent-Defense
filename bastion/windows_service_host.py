"""Explicit offline SCM host entry; no installation or secret provisioning."""
import argparse
from pathlib import Path
from .windows_service_secret import provider
from .service_core import run_core_scm


def run(name, state, secrets, sid):
    state, secrets = Path(state), Path(secrets)
    if not state.is_absolute() or not secrets.is_absolute():
        raise ValueError('absolute paths required')
    # Refuse aliases rather than silently replacing an untrusted path.
    if state.resolve(strict=True) != state or secrets.resolve(strict=True) != secrets:
        raise ValueError('path aliases not admitted')
    if state == secrets or state in secrets.parents or secrets in state.parents:
        raise ValueError('separate state and secret directories required')
    if not state.is_dir() or not secrets.is_dir():
        raise ValueError('existing directories required')
    return run_core_scm(name, state, sid, provider(secrets, sid, name))


def main(argv=None):
    p = argparse.ArgumentParser(description='Offline Bastion SCM candidate')
    p.add_argument('--name', required=True)
    p.add_argument('--state', required=True)
    p.add_argument('--secret-dir', required=True)
    p.add_argument('--sid', required=True)
    a = p.parse_args(argv)
    try:
        return run(a.name, a.state, a.secret_dir, a.sid)
    except Exception:
        # Deliberately no exception text or secret material.
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
