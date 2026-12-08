"""Separate mandatory-witness SCM entry point; no legacy fallback."""
import argparse
from pathlib import Path
from .windows_service_secret import provider
from .windows_remote_profile import load
from .service_core import run_core_scm_remote, run_core_scm_monitored_remote


def run(name, state, secrets, sid, witness_dir, host, port, witness_pin, *, monitored=False):
    if type(monitored) is not bool:
        raise ValueError('explicit monitoring selection required')
    roots = [Path(p) for p in (state, secrets, witness_dir)]
    for path in roots:
        if (not path.is_absolute() or path.resolve(strict=True) != path
                or not path.is_dir()):
            raise ValueError('existing absolute unaliased directories required')
    for i, left in enumerate(roots):
        for right in roots[i+1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError('independent state and credential directories required')
    state, secrets, witness_dir = roots
    remote = load(witness_dir, sid, name, host=host, port=port,
                  witness_pin=witness_pin)
    entry = run_core_scm_monitored_remote if monitored else run_core_scm_remote
    return entry(name, state, sid, provider(secrets, sid, name), remote)


def main(argv=None):
    p = argparse.ArgumentParser(description='Bastion mandatory remote witness SCM lab')
    p.add_argument('--name', required=True)
    p.add_argument('--state', required=True)
    p.add_argument('--secret-dir', required=True)
    p.add_argument('--sid', required=True)
    p.add_argument('--witness-dir', required=True)
    p.add_argument('--host', required=True)
    p.add_argument('--port', required=True, type=int)
    p.add_argument('--witness-key', required=True)
    p.add_argument('--monitored', action='store_true', help='V83 periodic verification profile')
    a = p.parse_args(argv)
    try:
        return run(a.name, a.state, a.secret_dir, a.sid, a.witness_dir,
                   a.host, a.port, a.witness_key, monitored=a.monitored)
    except Exception:
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
