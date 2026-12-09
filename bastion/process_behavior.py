"""Observation-only rolling process activity signals; no enforcement.

Thresholds are provisional, not malware probabilities. Parent PID is an
untrusted snapshot attribute, not an authenticated process identity.
"""
from collections import Counter, deque
from dataclasses import dataclass
from math import isfinite
from time import monotonic
from threading import Lock
from .process_changes import Changes
from .process_monitor import MonitorReport
from .windows_process_sensor import ProcessSample, MAX_PROCESSES


@dataclass(frozen=True)
class Assessment:
    status: str
    signals: tuple = ()
    appearances: int = 0
    departures: int = 0
    metadata_changes: int = 0
    max_parent_appearances: int = 0


class ProcessBehavior:
    """Consume each drain once, in order, from one trusted monitor.

    Snapshot-completion windows are not original process creation timestamps.
    Count only changes, not baseline inventory. A visibility fault invalidates
    completeness until a new explicitly constructed observation session.
    A trusted monitor's accepted changes may be summarized once at a
    delivery or sampling failure; they never imply continuous coverage.
    """
    def __init__(self, *, window=30, capacity=4096, burst=20,
                 parent_burst=10, churn=20, clock=monotonic):
        if (type(window) not in (int, float) or not isfinite(window)
                or not 1 <= window <= 300 or type(capacity) is not int
                or not 1 <= capacity <= 16384
                or any(type(n) is not int or not 1 <= n <= capacity
                       for n in (burst,parent_burst,churn))
                or not callable(clock)):
            raise ValueError('invalid behavior policy')
        self._window, self._capacity = window, capacity
        self._burst, self._parent_burst, self._churn = burst,parent_burst,churn
        self._clock = clock
        self._last = None
        self._last_observed = None
        self._samples = 0
        self._events = deque()
        self._parents = Counter()
        self._counts = Counter()
        self._fault = None
        self._lock = Lock()

    def _fail(self, reason):
        self._fault = reason
        return Assessment(reason)

    def _batch(self, batch):
        if (type(batch) is not Changes or batch.status != 'observed'
                or type(batch.elapsed) not in (int,float)
                or not isfinite(batch.elapsed) or not 0 <= batch.elapsed <= 300
                or any(type(x) is not tuple or len(x) > MAX_PROCESSES
                       for x in (batch.appeared,batch.disappeared,batch.changed))):
            raise ValueError('invalid observation')
        seen = set()
        events = []
        for kind, entries in (('appear',batch.appeared),('depart',batch.disappeared)):
            for sample in entries:
                if type(sample) is not ProcessSample or sample.pid in seen:
                    raise ValueError('invalid process change')
                seen.add(sample.pid)
                events.append((kind, sample.parent_pid if kind == 'appear' else None))
        for pair in batch.changed:
            if (type(pair) is not tuple or len(pair) != 2
                    or any(type(x) is not ProcessSample for x in pair)
                    or pair[0].pid != pair[1].pid or pair[0] == pair[1]
                    or pair[0].pid in seen):
                raise ValueError('invalid metadata change')
            seen.add(pair[0].pid)
            events.append(('change',None))
        if not events:
            raise ValueError('empty change batch')
        return events

    def consume(self, report):
        with self._lock:
            if self._fault:
                return Assessment(self._fault)
            if (type(report) is not MonitorReport or type(report.status) is not str
                    or type(report.samples) is not int or not 0 <= report.samples < 2**63
                    or type(report.batches) is not tuple or len(report.batches) > 128):
                return self._fail('invalid_report')
            partial=report.status in ('sample_gap','source_unavailable','delivery_capacity')
            if not partial and report.status not in ('starting','healthy','stopped'):
                return self._fail('visibility_uncertain')
            if (report.samples < self._samples
                    or len(report.batches) > report.samples - self._samples
                    or (report.status == 'starting' and (report.samples or report.batches))
                    or (report.status == 'healthy' and report.samples == 0)):
                return self._fail('invalid_report')
            try:
                now = self._clock()
                if (type(now) not in (int,float) or not isfinite(now)
                        or now < 0 or (self._last is not None and now < self._last)):
                    raise ValueError('invalid clock')
            except Exception:
                return self._fail('clock_invalid')
            incoming = []
            last_observed = self._last_observed
            received = 0
            try:
                for batch in report.batches:
                    events = self._batch(batch)
                    stamp = batch.observed_at
                    if (type(stamp) not in (int,float) or not isfinite(stamp)
                            or not 0 <= stamp <= now
                            or (last_observed is not None and stamp < last_observed)):
                        return self._fail('invalid_observation_time')
                    last_observed = stamp
                    received += len(events)
                    if received > self._capacity:
                        return self._fail('analysis_capacity')
                    if stamp > now-self._window:
                        incoming.extend((stamp,kind,parent) for kind,parent in events)
            except ValueError:
                return self._fail('invalid_report')
            # On coverage loss, do not republish a previously consumed window
            # if the failing drain contributes no fresh accepted observations.
            # Invalid batches and clocks have already been rejected above.
            if partial and not incoming:
                return self._fail('visibility_uncertain')
            while self._events and self._events[0][0] <= now-self._window:
                _, kind, parent = self._events.popleft()
                self._counts[kind] -= 1
                if parent is not None:
                    self._parents[parent] -= 1
                    if self._parents[parent] == 0:
                        del self._parents[parent]
            if len(self._events) + len(incoming) > self._capacity:
                return self._fail('analysis_capacity')
            for stamp,kind,parent in incoming:
                self._events.append((stamp,kind,parent))
                self._counts[kind] += 1
                if parent is not None:
                    self._parents[parent] += 1
            self._last, self._samples = now, report.samples
            self._last_observed = last_observed
            starts, ends, changes = (self._counts[k] for k in ('appear','depart','change'))
            largest = max(self._parents.values(), default=0)
            signals = []
            if starts >= self._burst:
                signals.append('appearance_burst')
            # Distinguish sustained appearance activity from one busy snapshot.
            # Distinct snapshot completion timestamps, not creation times.
            # Require the existing total threshold and three substantial
            # observation groups; equal timestamps never count twice.
            if starts >= self._burst and report.status=='healthy':
                by_stamp=Counter(stamp for stamp,kind,_ in self._events if kind=='appear')
                minimum=max(2,(self._burst+3)//4)
                if sum(count>=minimum for count in by_stamp.values())>=3:
                    signals.append('repeated_appearance_activity')
            if largest >= self._parent_burst:
                signals.append('parent_pid_activity')
            # A repeated pattern across different observed parent PID values.
            # PID 0 is unknown/system metadata, not an attributable parent.
            # Require substantial activity by each parent at shared distinct
            # observation times; this does not identify coordinating actors.
            if starts >= 2*self._parent_burst and report.status=='healthy':
                qualifying={parent for parent,count in self._parents.items()
                            if parent not in (0,4) and count>=self._parent_burst}
                if len(qualifying)>=2:
                    groups=Counter((parent,stamp) for stamp,kind,parent in self._events
                                   if kind=='appear' and parent in qualifying)
                    minimum=max(2,(self._parent_burst+3)//4)
                    by_parent={}
                    for (parent,stamp),count in groups.items():
                        if count>=minimum:
                            by_parent.setdefault(parent,set()).add(stamp)
                    # Count shared time pairs without a quadratic parent-pair
                    # comparison. Each time group is bounded by capacity.
                    pairs=set()
                    found=False
                    for stamps in by_parent.values():
                        if len(stamps)<2:
                            continue
                        # At most 128 substantial observations per parent;
                        # refuse extra pair analysis rather than overrun.
                        if len(stamps)>128:
                            continue
                        ordered=sorted(stamps)
                        for i,first in enumerate(ordered):
                            for second in ordered[i+1:]:
                                pair=(first,second)
                                if pair in pairs:
                                    found=True
                                    break
                                pairs.add(pair)
                                if len(pairs)>=self._capacity:
                                    break
                            if found or len(pairs)>=self._capacity:
                                break
                        if found or len(pairs)>=self._capacity:
                            break
                    if found:
                        signals.append('multi_parent_repeated_activity')
            if min(starts,ends) >= self._churn:
                signals.append('process_churn')
            if changes:
                signals.append('metadata_change_observed')
            status = 'review' if signals else 'routine'
            if partial:
                self._fault='visibility_uncertain'
                status=self._fault
            elif report.status != 'healthy':
                status = report.status
            return Assessment(status,tuple(signals),starts,ends,changes,largest)
