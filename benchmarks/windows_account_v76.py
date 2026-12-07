"""CI-only effective-access experiment with a separately provisioned synthetic user."""
import ctypes
from ctypes import wintypes
from pathlib import Path
import json
import os
import tempfile
from bastion.windows_owner import user_as_default_owner
from bastion.windows_storage import create_root,check_child
from bastion.windows_acl import _run

def main():
    if os.environ.get('GITHUB_ACTIONS')!='true':
        raise RuntimeError('CI-only separate account experiment')
    username=os.environ['BASTION_TEST_USER']
    password=os.environ.pop('BASTION_TEST_PASSWORD')
    a=ctypes.WinDLL('advapi32',use_last_error=True)
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    a.LogonUserW.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(wintypes.HANDLE)]
    a.LogonUserW.restype=wintypes.BOOL
    a.ImpersonateLoggedOnUser.argtypes=[wintypes.HANDLE]
    a.ImpersonateLoggedOnUser.restype=wintypes.BOOL
    a.RevertToSelf.argtypes=[]
    a.RevertToSelf.restype=wintypes.BOOL
    k.CloseHandle.argtypes=[wintypes.HANDLE]
    k.CloseHandle.restype=wintypes.BOOL
    token=wintypes.HANDLE()
    if not a.LogonUserW(username,'.',password,2,0,ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    del password
    try:
        with tempfile.TemporaryDirectory(prefix='bastion-v76-account-') as tmp:
            parent=Path(tmp)
            root=parent/'private'
            with user_as_default_owner():
                create_root(root)
                private=root/'fixture'
                private.write_bytes(b'synthetic-private')
                if not check_child(root,private): raise RuntimeError('owner mismatch')
            public=parent/'control'
            public.write_bytes(b'synthetic-control')
            # Grant only the dedicated test account access to this disposable control.
            # User names are fixed-format and supplied by the CI harness.
            if not username.startswith('bastionv76') or not username.isalnum():
                raise ValueError('unexpected fixture identity')
            script=r"""
$acl = [System.IO.File]::GetAccessControl($path)
$id = [System.Security.Principal.NTAccount]::new($env:COMPUTERNAME,'USER_PLACEHOLDER')
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($id,
 [System.Security.AccessControl.FileSystemRights]::Modify,$allow))
[System.IO.File]::SetAccessControl($path,$acl)
""".replace('USER_PLACEHOLDER',username)
            if _run(public,script)!=0: raise RuntimeError('positive control ACL failure')
            if not a.ImpersonateLoggedOnUser(token): raise ctypes.WinError(ctypes.get_last_error())
            try:
                # Positive control under the same impersonated identity proves the
                # test is not merely failing because the parent path is inaccessible.
                with public.open('r+b') as f:
                    if f.read()!=b'synthetic-control': raise RuntimeError('control read failed')
                    f.seek(0)
                    f.write(b'X')
                denied=[]
                for mode in ('rb','r+b'):
                    try:
                        with private.open(mode): pass
                    except PermissionError as exc:
                        if exc.winerror!=5 and exc.errno!=13: raise
                        denied.append(mode)
                    else:
                        raise RuntimeError('unexpected access under separate account')
            finally:
                if not a.RevertToSelf(): os._exit(2)
            if private.read_bytes()!=b'synthetic-private': raise RuntimeError('private fixture changed')
            print('V76_DISTINCT '+json.dumps(dict(positive_control_read_write=True,
                   private_read_denied='rb' in denied,private_write_denied='r+b' in denied,
                   private_unchanged=True),sort_keys=True),flush=True)
    finally:
        k.CloseHandle(token)

if __name__=='__main__':
    main()
