"""Administrator-only candidate installer; not yet a qualified distribution.

Run from a trusted administrator-controlled source tree with a prebuilt,
trusted package staging directory and a trusted machine-wide Python 3.11+.
No dependency downloads, automatic repairs, or deletion of retained evidence.
A failed install leaves the service disabled and the installation root for
manual diagnosis. Do not retry by deleting the key or evidence directories.
"""
import argparse
import ctypes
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


def install(stage,*,auto_start=False):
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
    plan=InstallPlan(str(root),str(interpreter),sid)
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
    checked_tree(code)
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
        command(acl,str(data),'/grant:r','*'+sid+':(OI)(CI)M')
        if descriptor()!=original:
            raise RuntimeError('Security descriptor drift')
        command(eventlog,'sl','Security','/ca:'+updated)
        mask=powershell(
            "$ErrorActionPreference='Stop'; "
            "$d=[System.Security.AccessControl.RawSecurityDescriptor]::new("
            "(Get-WinEvent -ListLog Security).SecurityDescriptor); "
            "@($d.DiscretionaryAcl | Where-Object {$_.SecurityIdentifier.Value -eq '"
            +sid+"'}) | ForEach-Object { '{0}:{1}:{2}' -f $_.AceQualifier,$_.AccessMask,$_.AceFlags }")
        if mask!='AccessAllowed:1:None':
            raise RuntimeError('exact Security read ACE not verified')
        command(sc,'start',SERVICE)
        wait_for(4)
        command(sc,'stop',SERVICE)
        wait_for(1)
        command(sc,*plan.activate())
        command(sc,'start',SERVICE)
        wait_for(4)
        if auto_start:
            command(sc,*plan.automatic())
        return True
    except BaseException:
        if registered:
            command(sc,*plan.disable(),check=False)
            command(sc,'stop',SERVICE,check=False)
        # Keep all files and the descriptor backup. No blind rollback over
        # concurrent Security ACL changes or unverified service state.
        raise


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion endpoint installer candidate')
    parser.add_argument('--staged-packages',required=True,type=Path)
    parser.add_argument('--auto-start',action='store_true')
    parser.add_argument('--confirm-trusted-staging',required=True,action='store_true',
                        help='Administrator confirms trusted interpreter and package contents')
    args=parser.parse_args(argv)
    try:
        install(args.staged_packages,auto_start=args.auto_start)
        print('Bastion endpoint SCM installation admitted.')
        return 0
    except Exception:
        print('Installation refused or incomplete; preserve files and inspect SCM.',file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
