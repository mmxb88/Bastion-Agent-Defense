"""Pure deployment plan for an administrator-staged Bastion package.

The installer must validate actual ACLs, hashes, interpreter trust, service
absence and Security channel permissions before applying this plan. No native
commands run at import or plan construction. No user-supplied shell command.
"""
from dataclasses import dataclass
from pathlib import PureWindowsPath
import re
from subprocess import list2cmdline

SERVICE='BastionEndpoint'
ASSET='local-endpoint'


def _path(value):
    path=PureWindowsPath(value)
    if (not path.is_absolute() or not re.fullmatch(r'[A-Za-z]:',path.drive)
            or '..' in path.parts or any('"' in p or '%' in p or '\r' in p or '\n' in p
                                        for p in path.parts)):
        raise ValueError('absolute local Windows path required')
    return path


@dataclass(frozen=True)
class InstallPlan:
    root:PureWindowsPath
    interpreter:PureWindowsPath
    sid:str
    name:str=SERVICE
    reader:str|None=None
    code_pin:str|None=None
    auto_start:bool=False
    protected_pin:str|None=None

    def __post_init__(self):
        root,interpreter=_path(self.root),_path(self.interpreter)
        if root==root.parent or interpreter.name.lower()!='python.exe':
            raise ValueError('invalid installation paths')
        if not re.fullmatch(r'S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}',self.sid):
            raise ValueError('dedicated virtual SID required')
        if type(self.auto_start) is not bool:
            raise ValueError('invalid startup policy')
        if self.name!=SERVICE:
            raise ValueError('fixed service name required')
        if self.code_pin is not None and (type(self.code_pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',self.code_pin)):
            raise ValueError('invalid installed code pin')
        if self.protected_pin is not None and (self.code_pin is None
                or type(self.protected_pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',self.protected_pin)):
            raise ValueError('invalid protected file policy pin')
        if self.reader is not None:
            from .windows_status_access import validate
            validate(self.reader,self.sid)
        object.__setattr__(self,'root',root)
        object.__setattr__(self,'interpreter',interpreter)

    @property
    def data(self):
        return self.root/'data'

    def image(self,mode):
        if mode not in ('provision','run'):
            raise ValueError('invalid service mode')
        args=[str(self.interpreter),'-I','-B',
            str(self.root/'code'/'endpoint_bootstrap.py'),mode,
            '--name',self.name,'--sid',self.sid,'--asset',ASSET,
            '--state',str(self.data/'state'),'--secret-dir',str(self.data/'keys'),
            '--status-dir',str(self.data/'status')]
        if self.reader is not None:
            args.extend(('--status-reader-sid',self.reader))
        if self.code_pin is not None:
            args.extend(('--installed-code-sha256',self.code_pin))
        if self.code_pin is not None and self.auto_start:
            args.append('--installed-auto-start')
        if self.protected_pin is not None:
            args.extend(('--protected-policy-sha256',self.protected_pin))
        return list2cmdline(args)

    def register(self):
        return ('create',self.name,'binPath=',self.image('provision'),
                'start=','demand','type=','own','obj=','NT SERVICE\\'+self.name)

    def activate(self):
        return ('config',self.name,'binPath=',self.image('run'),'start=',
                'auto' if self.auto_start else 'demand')

    def automatic(self):
        return ('config',self.name,'start=','auto')

    def disable(self):
        return ('config',self.name,'start=','disabled')

    def remove(self):
        return ('delete',self.name)
