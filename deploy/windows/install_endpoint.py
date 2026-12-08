"""Administrator-only candidate installer; not yet a qualified distribution.

Run from a trusted administrator-controlled source tree with a prebuilt,
trusted package staging directory and a trusted machine-wide Python 3.11+.
No dependency downloads, automatic repairs, or deletion of retained evidence.
A failed install leaves the service disabled and the installation root for
manual diagnosis. Do not retry by deleting the key or evidence directories.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from bastion.windows_install_plan import InstallPlan,SERVICE
from bastion.windows_acl import _shape
from bastion.windows_storage import create_root
from bastion.distribution_manifest import verify,inventory,_MAX_MANIFEST


def command(exe,*args,check=True):
    p=subprocess.run([str(exe),*map(str,args)],stdin=subprocess.DEVNULL,
                     capture_output=True,text=True,errors='replace',timeout=60)
    if check and p.returncode:
        raise RuntimeError('native installation command refused: '+Path(exe).name)
    return p


def checked_tree(root):
    if root.resolve(strict=True)!=root:
        raise ValueError('aliased staging directory')
    _shape(root,True)
    for directory,dirs,files in os.walk(root,followlinks=False):
        for name in dirs:
            _shape(Path(directory)/name,True)
        for name in files:
            _shape(Path(directory)/name,False)


def install(stage,manifest,pinned_sha256,*,auto_start=False,reader=None,protected_policy=None,protected_pin=None):
    if sys.platform!='win32' or not ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise RuntimeError('administrator Windows installer required')
    system=Path(os.environ['SystemRoot'])/'System32'
    sc,acl,eventlog=(system/x for x in ('sc.exe','icacls.exe','wevtutil.exe'))
    ps=system/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    def powershell(script):
        return command(ps,'-NoProfile','-NonInteractive','-Command',script).stdout.strip()
    def descriptor():
        value=powershell("$ErrorActionPreference='Stop'; (Get-WinEvent -ListLog Security).SecurityDescriptor")
        if not value or 'D:' not in value:
            raise RuntimeError('Security descriptor unavailable')
        return value
    def query():
        p=command(sc,'query',SERVICE,check=False)
        if p.returncode==1060:
            return None
        if p.returncode:
            raise RuntimeError('SCM query unavailable')
        fields=[re.search(r'(?m)^\s*'+x+r'\s*:\s*(\d+)',p.stdout)
                for x in ('STATE','WIN32_EXIT_CODE','SERVICE_EXIT_CODE')]
        if not all(fields):
            raise RuntimeError('SCM status unavailable')
        return tuple(int(x.group(1)) for x in fields)
    def wait_for(target):
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            current=query()
            if current is None:
                raise RuntimeError('registered service missing')
            if current[0]==target:
                if current[1:]!=(0,0):
                    raise RuntimeError('service reported failure')
                return
            if target==4 and current[0]==1:
                raise RuntimeError('service refused admission')
            time.sleep(.25)
        raise RuntimeError('SCM state deadline exceeded')

    stage=Path(stage)
    if not stage.is_absolute():
        raise ValueError('absolute staging path required')
    checked_tree(stage)
    verify(stage,manifest,pinned_sha256)
    if not (stage/'bastion'/'windows_endpoint_cli.py').is_file():
        raise ValueError('endpoint package not staged')
    interpreter=Path(sys._base_executable)
    if interpreter.resolve(strict=True)!=interpreter:
        raise ValueError('unaliased interpreter required')
    _shape(interpreter,False)
    parent=Path(os.environ['ProgramData']).resolve(strict=True)
    root=parent/'BastionEndpoint'
    if root.exists() or root.is_symlink() or query() is not None:
        raise ValueError('existing installation requires manual review')
    ids=set(re.findall(r'S-1-5-80-(?:\d+-){4}\d+',command(sc,'showsid',SERVICE).stdout))
    if len(ids)!=1:
        raise RuntimeError('service SID unavailable')
    sid=ids.pop()
    # Validate reader and paths before any installation changes.
    InstallPlan(str(root),str(interpreter),sid,reader=reader)
    policy_raw=None
    if (protected_policy is None)!=(protected_pin is None):
        raise ValueError('protected policy and independent pin required together')
    if protected_policy is not None:
        from bastion.protected_file_policy import read_policy,decode_policy
        policy_raw=read_policy(protected_policy,protected_pin)
        monitor=decode_policy(policy_raw,protected_pin)
        if monitor._root==root or root in monitor._root.parents or monitor._root in root.parents:
            raise ValueError('protected application must be separate from Bastion')
        if monitor.poll().status!='matched':
            raise ValueError('protected application reference refused')
    original=descriptor()
    if sid in original:
        raise ValueError('existing Security ACE requires review')
    updated=powershell(
        "$ErrorActionPreference='Stop'; "
        "$d=[System.Security.AccessControl.CommonSecurityDescriptor]::new("
        "$false,$false,(Get-WinEvent -ListLog Security).SecurityDescriptor); "
        "if (-not $d.IsDiscretionaryAclCanonical) { throw 'noncanonical ACL' }; "
        "$sid=[System.Security.Principal.SecurityIdentifier]::new('"+sid+"'); "
        "$d.DiscretionaryAcl.AddAccess("
        "[System.Security.AccessControl.AccessControlType]::Allow,$sid,1,"
        "[System.Security.AccessControl.InheritanceFlags]::None,"
        "[System.Security.AccessControl.PropagationFlags]::None); "
        "$d.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)"
    )
    if sid not in updated or descriptor()!=original:
        raise RuntimeError('Security descriptor changed before installation')
    create_root(root)
    code=root/'code'
    code.mkdir()
    shutil.copytree(stage,code/'packages')
    shutil.copyfile(Path(__file__).with_name('endpoint_bootstrap.py'),code/'endpoint_bootstrap.py')
    shutil.copyfile(Path(__file__).with_name('endpoint_dashboard.py'),code/'endpoint_dashboard.py')
    checked_tree(code)
    verify(code/'packages',manifest,pinned_sha256)
    # Trusted installer fixes the complete code inventory, including launchers.
    # The manifest itself is outside the monitored tree, under the protected root.
    code_manifest=inventory(code)
    code_pin=hashlib.sha256(code_manifest).hexdigest()
    plan=InstallPlan(str(root),str(interpreter),sid,reader=reader,code_pin=code_pin,auto_start=auto_start,protected_pin=protected_pin)
    baseline=root/'code.manifest.json'
    with baseline.open('xb') as f:
        f.write(code_manifest)
        f.flush()
        os.fsync(f.fileno())
    policy_path=root/'protected-policy.json'
    if policy_raw is not None:
        with policy_path.open('xb') as f:
            f.write(policy_raw)
            f.flush()
            os.fsync(f.fileno())
    data=root/'data'
    data.mkdir()
    # Management record is not readable through the service's non-inherited
    # root traverse grant. It contains no cryptographic keys.
    record=root/'installation.json'
    with record.open('x',encoding='ascii') as f:
        json.dump(dict(schema=1,service=SERVICE,sid=sid,original=original,
                       expected=updated,image=plan.image('run')),f,sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    registered=False
    try:
        command(sc,*plan.register())
        registered=True
        command(acl,str(root),'/grant:r','*'+sid+':RX')
        command(acl,str(code),'/grant:r','*'+sid+':(OI)(CI)RX','/T')
        command(acl,str(baseline),'/grant:r','*'+sid+':R')
        if policy_raw is not None:
            command(acl,str(policy_path),'/grant:r','*'+sid+':R')
        command(acl,str(data),'/grant:r','*'+sid+':(OI)(CI)M')
        if reader is not None:
            # Non-inherited traverse/read on parents only. The service creates
            # its private state/key roots and explicit status-only reader ACL.
            command(acl,str(root),'/grant:r','*'+reader+':RX')
            command(acl,str(data),'/grant:r','*'+reader+':RX')
            # Immutable installed application code is not secret. Never grant
            # recursive reader rights to the data directory.
            command(acl,str(code),'/grant:r','*'+reader+':(OI)(CI)RX','/T')
        if descriptor()!=original:
            raise RuntimeError('Security descriptor drift')
        command(eventlog,'sl','Security','/ca:'+updated)
        mask=powershell(
            "$ErrorActionPreference='Stop'; "
            "$d=[System.Security.AccessControl.RawSecurityDescriptor]::new("
            "(Get-WinEvent -ListLog Security).SecurityDescriptor); "
            "@($d.DiscretionaryAcl | Where-Object {$_.SecurityIdentifier.Value -eq '"
            +sid+"'}) | ForEach-Object { '{0}:{1}:{2}' -f $_.AceQualifier,$_.AccessMask,$_.AceFlags }")
        if descriptor()!=updated or mask!='AccessAllowed:1:None':
            raise RuntimeError('exact Security read ACE not verified')
        command(sc,'start',SERVICE)
        wait_for(4)
        command(sc,'stop',SERVICE)
        wait_for(1)
        command(sc,*plan.activate())
        command(sc,'start',SERVICE)
        wait_for(4)
        return True
    except BaseException:
        if registered:
            command(sc,*plan.disable(),check=False)
            command(sc,'stop',SERVICE,check=False)
        # Keep all files and the descriptor backup. No blind rollback over
        # concurrent Security ACL changes or unverified service state.
        raise


def unregister():
    """Remove only the known service; preserve the complete installation tree."""
    if sys.platform!='win32' or not ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise RuntimeError('administrator Windows installer required')
    root=Path(os.environ['ProgramData']).resolve(strict=True)/'BastionEndpoint'
    _shape(root,True)
    record=root/'installation.json'
    _shape(record,False)
    if record.stat().st_size>32768:
        raise ValueError('invalid management record size')
    meta=json.loads(record.read_text(encoding='ascii'))
    if (type(meta) is not dict or set(meta)!={'schema','service','sid','original','expected','image'}
            or meta['schema']!=1 or meta['service']!=SERVICE
            or not all(type(meta[k]) is str for k in ('sid','original','expected','image'))):
        raise ValueError('invalid management record')
    system=Path(os.environ['SystemRoot'])/'System32'
    sc,eventlog=system/'sc.exe',system/'wevtutil.exe'
    ps=system/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    ids=set(re.findall(r'S-1-5-80-(?:\d+-){4}\d+',command(sc,'showsid',SERVICE).stdout))
    if ids!={meta['sid']} or meta['sid'] in meta['original'] or meta['sid'] not in meta['expected']:
        raise ValueError('installation identity mismatch')
    def descriptor():
        return command(ps,'-NoProfile','-NonInteractive','-Command',
                       "$ErrorActionPreference='Stop'; (Get-WinEvent -ListLog Security).SecurityDescriptor").stdout.strip()
    config=command(sc,'qc',SERVICE).stdout
    image=re.search(r'(?m)^\s*BINARY_PATH_NAME\s*:\s*(.+)$',config)
    account=re.search(r'(?m)^\s*SERVICE_START_NAME\s*:\s*(.+)$',config)
    if (not image or image.group(1).strip()!=meta['image'] or not account
            or account.group(1).strip().lower()!=('NT SERVICE\\'+SERVICE).lower()):
        raise RuntimeError('service configuration drift; manual review required')
    if descriptor()!=meta['expected']:
        raise RuntimeError('Security descriptor drift; manual review required')
    command(sc,'config',SERVICE,'start=','disabled')
    command(sc,'stop',SERVICE,check=False)
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        output=command(sc,'query',SERVICE).stdout
        match=re.search(r'(?m)^\s*STATE\s*:\s*(\d+)',output)
        if not match:
            raise RuntimeError('service status unavailable')
        if int(match.group(1))==1:
            break
        time.sleep(.25)
    else:
        raise RuntimeError('service did not stop')
    if descriptor()!=meta['expected']:
        raise RuntimeError('Security descriptor drift; service remains disabled')
    command(eventlog,'sl','Security','/ca:'+meta['original'])
    if descriptor()!=meta['original']:
        raise RuntimeError('Security descriptor restoration uncertain')
    command(sc,'delete',SERVICE)
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        query=command(sc,'query',SERVICE,check=False)
        if query.returncode==1060:
            return True
        if query.returncode:
            raise RuntimeError('service removal uncertain')
        time.sleep(.25)
    raise RuntimeError('service removal not confirmed')


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion endpoint installer candidate')
    parser.add_argument('mode',choices=('install','unregister'))
    parser.add_argument('--staged-packages',type=Path)
    parser.add_argument('--manifest',type=Path)
    parser.add_argument('--manifest-sha256')
    parser.add_argument('--status-reader-sid')
    parser.add_argument('--protected-policy',type=Path)
    parser.add_argument('--protected-policy-sha256')
    parser.add_argument('--auto-start',action='store_true')
    parser.add_argument('--confirm-trusted-staging',action='store_true')
    args=parser.parse_args(argv)
    try:
        if args.mode=='install':
            if (args.staged_packages is None or args.manifest is None
                    or args.manifest_sha256 is None or not args.confirm_trusted_staging):
                parser.error('install requires explicit trusted staging confirmation')
            with args.manifest.open('rb') as f:
                manifest=f.read(_MAX_MANIFEST+1)
            install(args.staged_packages,manifest,args.manifest_sha256,auto_start=args.auto_start,
                    reader=args.status_reader_sid,protected_policy=args.protected_policy,
                    protected_pin=args.protected_policy_sha256)
            print('Bastion endpoint SCM installation admitted.')
        else:
            if args.staged_packages or args.manifest or args.manifest_sha256 or args.auto_start or args.confirm_trusted_staging or args.status_reader_sid or args.protected_policy or args.protected_policy_sha256:
                parser.error('unregister does not accept installation options')
            unregister()
            print('Bastion endpoint service removed; installation files retained.')
        return 0
    except Exception as exc:
        # Only fixed internally generated RuntimeError messages are safe to expose.
        reason=str(exc) if type(exc) in (RuntimeError,ValueError) and str(exc) in (
            'service configuration drift; manual review required',
            'Security descriptor drift; manual review required',
            'service status unavailable','service did not stop',
            'Security descriptor drift; service remains disabled',
            'Security descriptor restoration uncertain','service removal uncertain',
            'service removal not confirmed',
            'unaliased policy path required','invalid policy size','policy identity changed',
            'policy size changed','policy changed during read','protected policy pin refused',
            'invalid protected policy','explicit non-root local directory required',
            'local drive required','absolute unaliased trusted root required',
            'linked or unsupported distribution path','protected application must be separate from Bastion',
            'protected application reference refused','invalid protected file policy pin',
            'protected policy and independent pin required together') else type(exc).__name__
        print('Installation operation refused or incomplete: '+reason,file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
