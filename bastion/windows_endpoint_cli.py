"""Installable module entry; registration and permission provisioning are external.

The installer must pin the interpreter and module path in an immutable staging
directory, configure a dedicated virtual service identity, and explicitly
grant Security channel read access. No administrative action is performed here.
"""
import argparse
import re
import sys
from pathlib import Path
from .containment import _identifier
from .windows_endpoint_profile import _require_service_identity
from . import windows_endpoint_state as state
from . import windows_endpoint_status as status
from .windows_endpoint_host import persistent_service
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


def _installed_monitor(roots,pin):
    from .distribution_manifest import _open_read,_regular,_MAX_MANIFEST
    from .file_integrity_review import FileIntegrityMonitor
    data=roots[0].parent
    if (data.name!='data' or data.parent.name!='BastionEndpoint'
            or roots!=tuple(data/name for name in ('state','keys','status'))):
        raise ValueError('installed code policy requires fixed installation layout')
    root=data.parent
    baseline=root/'code.manifest.json'
    st=_regular(baseline)
    if not 1<=st.st_size<=_MAX_MANIFEST:
        raise ValueError('invalid installed code reference')
    with _open_read(baseline) as (f,_):
        raw=f.read(_MAX_MANIFEST+1)
    return FileIntegrityMonitor(root/'code',raw,pin)


def _protected_monitor(roots,pin):
    from .protected_file_policy import load_policy
    root=roots[0].parent.parent
    policy=root/'protected-policy.json'
    if pin is None:
        if policy.exists() or policy.is_symlink():
            raise ValueError('unbound protected policy')
        return None
    monitor=load_policy(policy,pin)
    if monitor._root==root or root in monitor._root.parents or monitor._root in root.parents:
        raise ValueError('protected application must be separate from Bastion')
    return monitor


def run(mode,name,sid,asset,storage,secrets,reports,*,reader=None,code_pin=None,auto_start=False,protected_pin=None):
    if (mode not in ('provision','run') or type(name) is not str
            or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',name) or not _identifier(asset)):
        raise ValueError('invalid service configuration')
    if type(auto_start) is not bool or (auto_start and code_pin is None):
        raise ValueError('invalid installed startup policy')
    if reader is not None:
        from .windows_status_access import validate
        validate(reader,sid)
    if code_pin is not None and (type(code_pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',code_pin)):
        raise ValueError('invalid installed code pin')
    if protected_pin is not None and (code_pin is None or type(protected_pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',protected_pin)):
        raise ValueError('invalid protected policy pin')
    if mode=='provision':
        def admit():
            _require_service_identity(sid)
            roots=_locations((storage,secrets,reports),new=True)
            if code_pin is not None and _installed_monitor(roots,code_pin).poll().status!='matched':
                raise RuntimeError('installed code integrity refused')
            options={}
            if code_pin is not None:
                from .windows_install_plan import InstallPlan
                monitor=_protected_monitor(roots,protected_pin)
                if monitor is not None and monitor.poll().status!='matched':
                    raise RuntimeError('protected application reference refused at provisioning')
                plan=InstallPlan(str(roots[0].parent.parent),str(Path(sys._base_executable)),
                                 sid,reader=reader,code_pin=code_pin,auto_start=auto_start,protected_pin=protected_pin)
                options.update(reference=True,installation_plan=plan)
            state.provision(roots[0],roots[1],sid,name,asset,**options)
            if reader is None:
                status.provision(roots[2])
            else:
                status.provision(roots[2],reader=reader)
            return True
        return run_scm(name,admit,lambda:True)
    active=[]
    def admit():
        _require_service_identity(sid)
        roots=_locations((storage,secrets,reports),new=False)
        sink=(status.StatusSink(roots[2]) if reader is None else
              status.StatusSink(roots[2],reader=reader))
        options={'history':True}
        if code_pin is not None:
            options['integrity_monitor']=_installed_monitor(roots,code_pin)
            options['reference']=True
            monitor=_protected_monitor(roots,protected_pin)
            if monitor is not None:
                options['protected_files']=monitor
        service=persistent_service(name,roots[0],roots[1],sid,asset,sink,**options)
        if service.admit() is not True:
            raise RuntimeError('endpoint admission refused')
        active.append(service)
        return True
    def inspect():
        return active[0].inspect()
    def shutdown():
        return active.pop().shutdown()
    return run_scm(name,admit,shutdown,idle=inspect,interval=5)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion Windows endpoint SCM candidate')
    parser.add_argument('mode',choices=('provision','run'))
    for flag in ('name','sid','asset','state','secret-dir','status-dir'):
        parser.add_argument('--'+flag,required=True)
    parser.add_argument('--status-reader-sid')
    parser.add_argument('--installed-code-sha256')
    parser.add_argument('--installed-auto-start',action='store_true')
    parser.add_argument('--protected-policy-sha256')
    args=parser.parse_args(argv)
    try:
        return run(args.mode,args.name,args.sid,args.asset,args.state,
                   args.secret_dir,args.status_dir,reader=args.status_reader_sid,code_pin=args.installed_code_sha256,auto_start=args.installed_auto_start,protected_pin=args.protected_policy_sha256)
    except Exception:
        # Never print keys, file contents, or exception details.
        return 2


if __name__=='__main__':
    raise SystemExit(main())
