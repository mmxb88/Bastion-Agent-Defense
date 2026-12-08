"""Monitor an explicitly approved, stable local directory against a trusted pin.

Read only, no automatic baseline, repair, quarantine or recursive host scan.
This detects snapshot differences, not transient changes or malicious intent.
A privileged attacker controlling the monitor and baseline is outside scope.
"""
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path
from threading import Lock
from time import perf_counter
import re
from .distribution_manifest import inventory,_MAX_MANIFEST


@dataclass(frozen=True)
class FileIntegrityReview:
    status:str


class FileIntegrityMonitor:
    def __init__(self,root,manifest,pin,*,clock=perf_counter,max_duration=10):
        if (type(manifest) is not bytes or not 1<=len(manifest)<=_MAX_MANIFEST
                or type(pin) is not str or not re.fullmatch(r'[a-f0-9]{64}',pin)
                or sha256(manifest).hexdigest()!=pin
                or not callable(clock) or type(max_duration) not in (float,int)
                or not isfinite(max_duration) or not .01<=max_duration<=60):
            raise ValueError('invalid pinned integrity policy')
        root=Path(root)
        if not root.is_absolute() or root.resolve(strict=True)!=root:
            raise ValueError('absolute unaliased monitored root required')
        self._root,self._manifest=root,manifest
        self._clock,self._duration=clock,max_duration
        self._lock=Lock()
        self._fault=None
        self._last=None

    def poll(self):
        with self._lock:
            if self._fault is not None:
                return FileIntegrityReview(self._fault)
            try:
                start=self._clock()
                if (type(start) not in (float,int) or not isfinite(start) or start<0
                        or (self._last is not None and start<self._last)):
                    raise ValueError('invalid clock')
                actual=inventory(self._root)
                # A completed, consistent inventory mismatch is positive
                # evidence. Timing uncertainty cannot downgrade it.
                if actual!=self._manifest:
                    self._fault='changed'
                    return FileIntegrityReview('changed')
                end=self._clock()
                if (type(end) not in (float,int) or not isfinite(end)
                        or not 0<=end-start<=self._duration):
                    self._fault='timing_uncertain'
                self._last=end
            except Exception:
                self._fault='unavailable'
            return FileIntegrityReview(self._fault or 'matched')
