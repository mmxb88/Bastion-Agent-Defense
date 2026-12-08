"""Explicit operator read access to a separate status directory only.

No permission change to evidence, secrets, SCM, or the parent directory.
A trusted installer must ensure the parent does not grant the operator
write/delete-child rights. Administrators and SYSTEM remain trusted.
"""
import re
from pathlib import Path
from .windows_acl import _run,_shape
from .windows_storage import current_sid,check_root

_PATTERN=r'S-1-5-(?:21-(?:[0-9]{1,10}-){3}[0-9]{1,10}|80-(?:[0-9]{1,10}-){4}[0-9]{1,10})'


def validate(reader,owner=None):
    if type(reader) is not str or not re.fullmatch(_PATTERN,reader) or reader==owner:
        raise ValueError('explicit distinct account SID required')
    if any(int(n)>4294967295 for n in reader.split('-')[4:]):
        raise ValueError('invalid account SID component')
    return reader


def _prefix(reader):
    return "$reader = [System.Security.Principal.SecurityIdentifier]::new('"+validate(reader)+"')\n"


_CHECK=r"""
$read = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
$inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
function Test-Profile($item,$root) {
    if ($root) { $a=[System.IO.Directory]::GetAccessControl($item) }
    else { $a=[System.IO.File]::GetAccessControl($item) }
    if ($a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $owner.Value -or
        -not $a.AreAccessRulesCanonical -or $a.AreAccessRulesProtected -ne $root) { exit 3 }
    $expected=@($owner.Value,$system.Value,$reader.Value)
    $rules=@($a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 3) { exit 3 }
    $seen=@()
    foreach ($rule in $rules) {
        $sid=$rule.IdentityReference.Value
        if ($sid -notin $expected -or $sid -in $seen -or
            $rule.AccessControlType -ne $allow -or
            $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None -or
            $rule.IsInherited -eq $root) { exit 3 }
        $required=$rights
        if ($sid -eq $reader.Value) { $required=$read }
        if ($rule.FileSystemRights -ne $required) { exit 3 }
        if ($root) {
            if ($rule.InheritanceFlags -ne $inherit) { exit 3 }
        } elseif ($rule.InheritanceFlags -ne [System.Security.AccessControl.InheritanceFlags]::None) { exit 3 }
        $seen += $sid
    }
}
Test-Profile $path $true
foreach ($name in @('status.json','status.pending')) {
    $file=[System.IO.Path]::Combine($path,$name)
    if ([System.IO.File]::Exists($file)) { Test-Profile $file $false }
}
exit 0
"""


def check(root,reader,*,pending=False):
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise ValueError('absolute unaliased status root required')
    validate(reader,current_sid())
    _shape(root,True)
    names={'status.json','status.pending'} if pending else {'status.json'}
    if {p.name for p in root.iterdir()}!=names:
        raise ValueError('unexpected status inventory')
    for name in names:
        _shape(root/name,False)
    if _run(root,_prefix(reader)+_CHECK)!=0:
        raise ValueError('operator status ACL mismatch')


def grant_new(root,reader):
    """Explicit provisioning only: never called by service reopening."""
    reader=validate(reader,current_sid())
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise ValueError('absolute unaliased status root required')
    check_root(root)
    if {p.name for p in root.iterdir()}!={'status.json'}:
        raise ValueError('new status projection required')
    from .windows_evidence import _private
    _private(root,root/'status.json')
    # Read-only ACE, inherited by atomic replacement files.
    script=r"""
$a=[System.IO.Directory]::GetAccessControl($path)
$inherit=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$a.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
    $reader,[System.Security.AccessControl.FileSystemRights]::ReadAndExecute,$inherit,
    [System.Security.AccessControl.PropagationFlags]::None,$allow))
[System.IO.Directory]::SetAccessControl($path,$a)
exit 0
"""
    if _run(root,_prefix(reader)+script)!=0:
        raise RuntimeError('operator grant refused')
    check(root,reader)
