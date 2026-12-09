"""Read-only integrity observation from a separately trusted observer.

Never enroll the current installation or repair it. The expected manifest
must come from a trusted release, not the observed installation. A complete
inventory is not an atomic snapshot; the observer itself must be trusted.
"""
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path
import os
import re
from time import monotonic
from .distribution_manifest import inventory,_MAX_MANIFEST,_regular,_open_read,_signature


@dataclass(frozen=True)
class DistributionObservation:
    current:str
    last_fault:str|None


class DistributionWatch:
    def __init__(self,root,manifest,pin,*,clock=monotonic):
        root=Path(root)
        if (not root.is_absolute() or root==root.parent or '..' in root.parts
                or type(manifest) is not bytes or not 1<=len(manifest)<=_MAX_MANIFEST
                or type(pin) is not str or not re.fullmatch(r'[0-9a-f]{64}',pin)
                or sha256(manifest).hexdigest()!=pin or not callable(clock)):
            raise ValueError('independently pinned distribution manifest required')
        self._root,self._manifest,self._clock=root,manifest,clock
        self._high=None
        self._last=None

    def _tick(self):
        value=self._clock()
        if (type(value) not in (float,int) or not isfinite(value) or value<0
                or (self._high is not None and value<self._high)):
            raise ValueError('uncertain inventory clock')
        self._high=value
        return value

    def poll(self):
        current='unavailable'
        try:
            start=self._tick()
            actual=inventory(self._root)
            current='matched' if actual==self._manifest else 'changed'
            if self._tick()-start>=10 and current=='matched':
                current='unavailable'
        except Exception:
            if current!='changed':
                current='unavailable'
        if current!='matched':
            self._last=current
        return DistributionObservation(current,self._last)


def load_distribution_watch(root,manifest_path,pin):
    """Load bounded independently pinned manifest from trusted storage."""
    path=Path(manifest_path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError('absolute unaliased manifest required')
    before=_regular(path)
    if not 1<=before.st_size<=_MAX_MANIFEST:
        raise ValueError('invalid manifest size')
    with _open_read(path) as (stream,native):
        if native is None and _signature(os.fstat(stream.fileno()))!=_signature(before):
            raise ValueError('manifest identity changed')
        if native is not None and native[3]!=before.st_size:
            raise ValueError('manifest size changed')
        raw=stream.read(_MAX_MANIFEST+1)
        if len(raw)!=before.st_size or _signature(_regular(path))!=_signature(before):
            raise ValueError('manifest changed during read')
        if native is None and _signature(os.fstat(stream.fileno()))!=_signature(before):
            raise ValueError('manifest changed during read')
    return DistributionWatch(root,raw,pin)
