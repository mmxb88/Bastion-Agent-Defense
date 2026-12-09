"""Independent observation of explicitly pinned policy bytes.

No automatic enrollment, repair or service action. Trusted parent directories
and an independently provisioned digest are required. Polling misses transient
changes; mismatches are observations, not proof of hostile intent.
"""
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path
import re
from time import monotonic
from .protected_file_policy import _read_policy_bytes


@dataclass(frozen=True)
class PolicyObservation:
    current:str
    last_fault:str|None


class PolicyWatch:
    def __init__(self,path,pin,*,clock=monotonic):
        path=Path(path)
        if (not path.is_absolute() or path==path.parent or '..' in path.parts
                or type(pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',pin)
                or not callable(clock)):
            raise ValueError('explicit policy path and independent pin required')
        self._path,self._pin,self._clock=path,pin,clock
        self._last=None
        self._high=None

    def _tick(self):
        now=self._clock()
        if (type(now) not in (int,float) or not isfinite(now) or now<0
                or (self._high is not None and now<self._high)):
            raise ValueError('uncertain policy observation clock')
        self._high=now
        return now

    def poll(self):
        current='unavailable'
        try:
            start=self._tick()
            try:
                raw=_read_policy_bytes(self._path)
            except FileNotFoundError:
                current='missing'
                raw=None
            if raw is not None:
                current='changed' if sha256(raw).hexdigest()!=self._pin else 'matched'
            if self._tick()-start>=5 and current=='matched':
                current='unavailable'
        except Exception:
            if current not in ('changed','missing'):
                current='unavailable'
        if current!='matched':
            self._last=current
        return PolicyObservation(current,self._last)
