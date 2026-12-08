"""Installable module entry; registration and permission provisioning are external.

The installer must pin the interpreter and module path in an immutable staging
directory, configure a dedicated virtual service identity, and explicitly
grant Security channel read access. No administrative action is performed here.
"""
import argparse
import re
from pathlib import Path
from .containment import _identifier
from .windows_endpoint_profile import _require_service_identity
from . import windows_endpoint_state as state
from . import windows_endpoint_status as status
from .windows_endpoint_host import run_persistent_scm
from .windows_scm import run_scm


def _locations(paths,*,new):
    roots=tuple(Path(p) for p in paths)
    if len(roots)!=3:
        raise ValueError('three separate roots required')
    for root in roots:
        if not root.is_absolute():
            raise ValueError('absolute roots required')
        if new:
            if root.parent.resolve(strict=True)!=root.parent or root.exists() or root.is_symlink():
                raise ValueError('new unaliased roots required')
        elif root.resolve(strict=True)!=root or not root.is_dir():
            raise ValueError('existing unaliased roots required')
    for i,a in enumerate(roots):
        for b in roots[i+1:]:
            if a==b or a in b.parents or b in a.parents:
                raise ValueError('separate nonnested roots required')
    return roots


def run(mode,name,sid,asset,storage,secrets,reports):
    if (mode not in ('provision','run') or type(name) is not str
            or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',name) or not _identifier(asset)):
        raise ValueError('invalid service configuration')
    _require_service_identity(sid)
    storage,secrets,reports=_locations((storage,secrets,reports),new=mode=='provision')
    if mode=='provision':
        def admit():
            state.provision(storage,secrets,sid,name,asset)
            status.provision(reports)
            return True
        return run_scm(name,admit,lambda:True)
    # Status is not authoritative evidence. Opening it does not create files.
    sink=status.StatusSink(reports)
    return run_persistent_scm(name,storage,secrets,sid,asset,sink)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion Windows endpoint SCM candidate')
    parser.add_argument('mode',choices=('provision','run'))
    for flag in ('name','sid','asset','state','secret-dir','status-dir'):
        parser.add_argument('--'+flag,required=True)
    args=parser.parse_args(argv)
    try:
        return run(args.mode,args.name,args.sid,args.asset,args.state,
                   args.secret_dir,args.status_dir)
    except Exception:
        # Never print keys, file contents, or exception details.
        return 2


if __name__=='__main__':
    raise SystemExit(main())
