"""Native Windows storage lab; synthetic data only, not persistent service admission."""
import argparse
import csv
import ctypes
from ctypes import wintypes
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
from .windows_acl import _native,_shape,_run

# Inspect the inheritable root profile or inherited file profile, without repair.
_RULES = r"""
if ([System.IO.Directory]::Exists($path)) { $acl = [System.IO.Directory]::GetAccessControl($path) }
else { $acl = [System.IO.File]::GetAccessControl($path) }
$expected = @($owner.Value)
if ($owner.Value -ne $system.Value) { $expected += $system.Value }
$actualOwner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
if (-not $acl.AreAccessRulesCanonical) { exit 3 }
$rules = @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
if ($rules.Count -ne $expected.Count) { exit 3 }
$seen = @()
foreach ($rule in $rules) {
    $sid = $rule.IdentityReference.Value
    if ($sid -notin $expected -or $sid -in $seen -or
        $rule.AccessControlType -ne $allow -or $rule.FileSystemRights -ne $rights -or
        $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None) { exit 3 }
    $seen += $sid
    MODE_CHECK
}
exit 0
"""
_ROOT = _RULES.replace('MODE_CHECK',r"""
if ($actualOwner -ne $owner.Value -or -not $acl.AreAccessRulesProtected -or $rule.IsInherited -or
    $rule.InheritanceFlags -ne ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)) { exit 3 }
""")
_CHILD = _RULES.replace('MODE_CHECK',r"""
if ($acl.AreAccessRulesProtected -or -not $rule.IsInherited -or
    $rule.InheritanceFlags -ne [System.Security.AccessControl.InheritanceFlags]::None) { exit 3 }
""")
_OWNER = r"""
$acl = [System.IO.File]::GetAccessControl($path)
if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $owner.Value) { exit 3 }
exit 0
"""


def current_sid():
    _native()
    exe=Path(os.environ['SystemRoot'])/'System32'/'whoami.exe'
    p=subprocess.run([str(exe),'/user','/fo','csv','/nh'],capture_output=True,timeout=10,check=True)
    rows=list(csv.reader(p.stdout.decode('ascii',errors='replace').splitlines()))
    if len(rows)!=1 or len(rows[0])!=2 or not re.fullmatch(r'S-1-(?:[0-9]+-)*[0-9]+',rows[0][1]):
        raise ValueError('invalid identity')
    return rows[0][1]


def create_root(path):
    """Create a new directory with an explicit protected DACL in the creation call."""
    _native()
    path=Path(path).absolute()
    _shape(path.parent,True)
    sid=current_sid()
    sddl='O:'+sid+'D:P(A;OICI;FA;;;'+sid+')'
    if sid!='S-1-5-18': sddl+='(A;OICI;FA;;;SY)'
    class SecurityAttributes(ctypes.Structure):
        _fields_=[('nLength',wintypes.DWORD),('lpSecurityDescriptor',ctypes.c_void_p),
                  ('bInheritHandle',wintypes.BOOL)]
    adv=ctypes.WinDLL('advapi32',use_last_error=True)
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    convert=adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(wintypes.DWORD)]
    convert.restype=wintypes.BOOL
    create=kernel.CreateDirectoryW
    create.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(SecurityAttributes)]
    create.restype=wintypes.BOOL
    free=kernel.LocalFree
    free.argtypes=[ctypes.c_void_p]
    free.restype=ctypes.c_void_p
    sd=ctypes.c_void_p()
    if not convert(sddl,1,ctypes.byref(sd),None): raise ctypes.WinError(ctypes.get_last_error())
    try:
        sa=SecurityAttributes(ctypes.sizeof(SecurityAttributes),sd,False)
        if not create(str(path),ctypes.byref(sa)): raise ctypes.WinError(ctypes.get_last_error())
    finally:
        free(sd)
    check_root(path)


def check_root(path):
    if _run(_shape(path,True),_ROOT)!=0: raise ValueError('storage root ACL mismatch')


def check_child(root,path):
    root=Path(root).absolute()
    path=Path(path).absolute()
    if path.parent!=root: raise ValueError('direct child required')
    check_root(root)
    _shape(path,False)
    if _run(path,_CHILD)!=0: raise ValueError('storage child ACL mismatch')
    return _run(path,_OWNER)==0


def diagnostic():
    _native()
    with tempfile.TemporaryDirectory(prefix='bastion-storage-check-') as tmp:
        root=Path(tmp)/'private'
        create_root(root)
        dbpath=root/'fixture.db'
        owners={}
        def inspect(name):
            owners[name]=check_child(root,root/name)
        with closing(sqlite3.connect(dbpath)) as db:
            db.execute('PRAGMA temp_store=MEMORY')
            if db.execute('PRAGMA journal_mode=DELETE').fetchone()[0]!='delete':
                raise RuntimeError('rollback journal mode unavailable')
            db.execute('CREATE TABLE sample (value INTEGER)')
            db.execute('INSERT INTO sample VALUES (1)')
            db.commit()
            inspect('fixture.db')
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE sample SET value=2')
            inspect('fixture.db-journal')
            db.rollback()
            if db.execute('SELECT value FROM sample').fetchone()!=(1,):
                raise RuntimeError('rollback mismatch')
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0]!='wal':
                raise RuntimeError('WAL unavailable')
            db.execute('UPDATE sample SET value=3')
            db.commit()
            inspect('fixture.db-wal')
            inspect('fixture.db-shm')
        with closing(sqlite3.connect(dbpath.as_uri()+'?mode=rw',uri=True)) as db:
            if db.execute('SELECT value FROM sample').fetchone()!=(3,):
                raise RuntimeError('reopen mismatch')
        return dict(platform='win32',root_acl_at_creation=True,restricted_inherited_dacl=sorted(owners),
                    owner_matches_current_identity=owners,rollback=True,reopen=True,
                    persistent_service='unsupported',scope='synthetic-temporary-fixtures')


def main(argv=None):
    argparse.ArgumentParser(description='Disposable Windows SQLite storage ACL lab').parse_args(argv)
    try:
        print(json.dumps(diagnostic(),sort_keys=True),flush=True)
    except (OSError,ValueError,RuntimeError,sqlite3.Error,subprocess.SubprocessError):
        print('Bastion Windows storage diagnostic failed or refused',file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
