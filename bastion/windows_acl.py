"""Disposable Windows ACL qualification primitives, not persistent-state admission.

The caller must own a trusted parent directory. Path checks are not race-free.
Do not use these diagnostics with real credentials.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

_PREAMBLE = r"""
$ErrorActionPreference = 'Stop'
$path = $env:BASTION_ACL_PROBE_PATH
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$rights = [System.Security.AccessControl.FileSystemRights]::FullControl
$allow = [System.Security.AccessControl.AccessControlType]::Allow
"""
_SET = r"""
$isDirectory = [System.IO.Directory]::Exists($path)
if ($isDirectory) { $acl = [System.Security.AccessControl.DirectorySecurity]::new() }
else { $acl = [System.Security.AccessControl.FileSecurity]::new() }
$sddl = 'O:' + $owner.Value + 'D:P(A;;FA;;;' + $owner.Value + ')'
if ($owner.Value -ne $system.Value) { $sddl += '(A;;FA;;;SY)' }
$sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
$acl.SetSecurityDescriptorSddlForm($sddl,$sections)
if ($isDirectory) { [System.IO.Directory]::SetAccessControl($path,$acl) }
else { [System.IO.File]::SetAccessControl($path,$acl) }
"""
_CHECK = r"""
if ([System.IO.Directory]::Exists($path)) { $acl = [System.IO.Directory]::GetAccessControl($path) }
else { $acl = [System.IO.File]::GetAccessControl($path) }
$expected = @($owner.Value)
if ($owner.Value -ne $system.Value) { $expected += $system.Value }
if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $owner.Value) { exit 3 }
if (-not $acl.AreAccessRulesProtected -or -not $acl.AreAccessRulesCanonical) { exit 3 }
$rules = @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
if ($rules.Count -ne $expected.Count) { exit 3 }
$seen = @()
foreach ($rule in $rules) {
    $sid = $rule.IdentityReference.Value
    if ($sid -notin $expected -or $sid -in $seen -or $rule.IsInherited -or
        $rule.AccessControlType -ne $allow -or $rule.FileSystemRights -ne $rights -or
        $rule.InheritanceFlags -ne [System.Security.AccessControl.InheritanceFlags]::None -or
        $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None) { exit 3 }
    $seen += $sid
}
exit 0
"""
_WIDEN = r"""
if ([System.IO.Directory]::Exists($path)) { $acl = [System.IO.Directory]::GetAccessControl($path) }
else { $acl = [System.IO.File]::GetAccessControl($path) }
$users = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    $users,[System.Security.AccessControl.FileSystemRights]::Read,$allow))
if ([System.IO.Directory]::Exists($path)) { [System.IO.Directory]::SetAccessControl($path,$acl) }
else { [System.IO.File]::SetAccessControl($path,$acl) }
"""
_INHERIT = r"""
if ([System.IO.Directory]::Exists($path)) { $acl = [System.IO.Directory]::GetAccessControl($path) }
else { $acl = [System.IO.File]::GetAccessControl($path) }
$acl.SetAccessRuleProtection($false,$false)
if ([System.IO.Directory]::Exists($path)) { [System.IO.Directory]::SetAccessControl($path,$acl) }
else { [System.IO.File]::SetAccessControl($path,$acl) }
"""
_JUNCTION = r"""
New-Item -ItemType Junction -Path $path -Target $env:BASTION_ACL_PROBE_TARGET | Out-Null
"""


def _native():
    if sys.platform!='win32' or os.name!='nt':
        raise ValueError('native Windows required')


def _run(path,script,*,target=None):
    _native()
    powershell=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    encoded=base64.b64encode((_PREAMBLE+script).encode('utf-16-le')).decode('ascii')
    env=dict(os.environ,BASTION_ACL_PROBE_PATH=str(Path(path).absolute()))
    # Do not inherit PowerShell 7 module search paths into Windows PowerShell 5.1.
    env['PSModulePath']=str(powershell.parent/'Modules')
    if target is not None:
        env['BASTION_ACL_PROBE_TARGET']=str(Path(target).absolute())
    result=subprocess.run([str(powershell),'-NoProfile','-NonInteractive','-EncodedCommand',encoded],
                          env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
    if result.returncode not in (0,3):
        raise RuntimeError('Windows ACL command failed: '+result.stderr.decode('utf-8',errors='replace')[:2400])
    return result.returncode


def _shape(path,directory):
    _native()
    path=Path(path)
    s=path.lstat()
    if (s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or
        not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)) or
        (not directory and s.st_nlink!=1)):
        raise ValueError('unsupported path type or link')
    return path


def check_private(path,*,directory=False):
    path=_shape(path,directory)
    if _run(path,_CHECK)!=0:
        raise ValueError('Windows ACL outside strict diagnostic profile')


def _protect(path,*,directory=False):
    path=_shape(path,directory)
    if _run(path,_SET)!=0:
        raise RuntimeError('ACL provisioning refused')
    check_private(path,directory=directory)


def _expect_refusal(path,*,directory=False):
    try:
        check_private(path,directory=directory)
    except ValueError:
        return
    raise RuntimeError('unsafe fixture admitted')


def diagnostic():
    _native()
    with tempfile.TemporaryDirectory(prefix='bastion-acl-check-') as tmp:
        root=Path(tmp)/'private'
        root.mkdir()
        _protect(root,directory=True)
        f=root/'fixture'
        f.write_bytes(b'synthetic ACL fixture')
        _protect(f)
        _run(f,_WIDEN)
        _expect_refusal(f)
        _protect(f)
        _run(f,_INHERIT)
        _expect_refusal(f)
        _protect(f)
        alias=root/'alias'
        os.link(f,alias)
        _expect_refusal(f)
        alias.unlink()
        check_private(f)
        target=root/'target'
        target.mkdir()
        junction=root/'junction'
        _run(junction,_JUNCTION,target=target)
        try:
            _expect_refusal(junction,directory=True)
        finally:
            junction.rmdir()
    return dict(platform='win32',owner_and_system_only=True,protected_dacl=True,
                widened_acl='refused',inheritance='refused',hardlink='refused',
                junction='refused',scope='synthetic-temporary-fixtures',
                persistent_service='unsupported')


def main(argv=None):
    p=argparse.ArgumentParser(description='Disposable Windows ACL diagnostic')
    p.parse_args(argv)
    try:
        print(json.dumps(diagnostic(),sort_keys=True),flush=True)
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
        print('Bastion ACL diagnostic failed or refused',file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
