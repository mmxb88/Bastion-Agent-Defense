"""Single-asset process, TCP and authenticated security review.

A TCP association is candidate evidence for a selected instance. Process
activity and security events describe the asset, not that instance. Temporal
co-occurrence is not causal attribution. No network or process enforcement.
The trusted owner must poll periodically and exclusively; native calls are
synchronous and cannot be cancelled by the duration check.
"""
from dataclasses import dataclass, replace
from math import isfinite
from threading import Lock
from time import time
from .authentication_review import AuthenticationMonitor, AuthenticationReview
from .process_monitor import ProcessMonitor
from .process_review import ProcessReview, Review
from .process_tcp_association import observe_tcp
from .tcp_behavior import TcpBehavior, TcpReview
from .windows_process_identity import ProcessIdentity, inspect_identity
from .windows_tcp_sensor import tcp_inventory


@dataclass(frozen=True)
class EndpointReport:
    visibility: str
    priority: str = 'undetermined'
    process: Review | None = None
    tcp: TcpReview | None = None
    signals: tuple = ()
    authentication: AuthenticationReview | None = None
    triage: str = 'undetermined'
    evidence: str = 'disabled'
    evidence_sequence: int = 0


class EndpointReview:
    """Review-only session; no raw endpoint data in the combined report."""
    def __init__(self, asset, collectors, *, audience, monitor, identity,
                 family=4, window=30, peer_threshold=20, burst=20,
                 parent_burst=10, churn=20, wall_clock=time,
                 identity_source=inspect_identity, tcp_source=tcp_inventory,
                 authentication_monitor=None, journal=None):
        if (type(monitor) is not ProcessMonitor
                or type(identity) is not ProcessIdentity
                or not callable(identity_source) or not callable(tcp_source)
                or (authentication_monitor is not None and
                    type(authentication_monitor) is not AuthenticationMonitor)):
            raise ValueError('invalid endpoint review policy')
        if journal is not None:
            from .endpoint_journal import EndpointJournal
            if type(journal) is not EndpointJournal or journal.asset!=asset:
                raise ValueError('invalid endpoint journal binding')
        self._journal=journal
        self._evidence_fault=False
        self._last_archived=None
        self._last_sequence=0
        clock=monitor.observation_clock
        self._process=ProcessReview(asset,collectors,audience=audience,
            monitor=monitor,window=window,burst=burst,parent_burst=parent_burst,
            churn=churn,wall_clock=wall_clock,clock=clock)
        self._tcp=TcpBehavior(identity,family=family,peer_threshold=peer_threshold,
                              max_gap=window,clock=clock)
        self._identity,self._family,self._clock=identity,family,clock
        self._identity_source,self._tcp_source=identity_source,tcp_source
        self._network_fault=None
        self._authentication=authentication_monitor
        self._started,self._closed=False,False
        self._close_failed=False
        self._lock=Lock()

    def start(self):
        with self._lock:
            if self._started or self._closed:
                raise RuntimeError('endpoint review cannot restart')
            if self._journal is not None:
                self._journal.latest()
            self._process.start()
            self._started=True

    def ingest(self,envelope,tag):
        # Preserve the original authenticated admission, including after
        # a TCP-only fault. TCP candidates are never converted into events.
        with self._lock:
            return self._process.ingest(envelope,tag)

    def _archive(self,report):
        if self._journal is None:
            return report
        try:
            if self._evidence_fault:
                raise RuntimeError('evidence recovery required')
            latest=self._journal.latest()
            relevant=(report.priority in ('review','urgent_review')
                      or report.visibility=='degraded')
            if not relevant:
                self._last_archived=None
                return replace(report,evidence='verified')
            summary=(report.visibility,report.priority,report.triage)
            if summary==self._last_archived:
                if (latest is None or latest.sequence!=self._last_sequence or
                    (latest.visibility,latest.priority,latest.triage)!=summary):
                    raise RuntimeError('unexpected evidence head')
                return replace(report,evidence='unchanged',evidence_sequence=latest.sequence)
            retained=self._journal.record(report)
            self._last_archived=summary
            self._last_sequence=retained.sequence
            return replace(report,evidence='retained',evidence_sequence=retained.sequence)
        except Exception:
            self._evidence_fault=True
            # Preserve live alert priority even if its retention is uncertain.
            priority='undetermined' if report.priority=='routine' else report.priority
            triage=priority if report.triage in ('routine','observe') else report.triage
            return replace(report,visibility='degraded',priority=priority,triage=triage,
                           signals=report.signals+('endpoint_evidence_unavailable',),
                           evidence='unavailable')

    def poll(self):
        with self._lock:
            if self._closed:
                return EndpointReport('degraded' if self._close_failed else 'stopped')
            if not self._started:
                return EndpointReport('new')
            if self._network_fault is None:
                try:
                    observation=observe_tcp(self._identity,family=self._family,
                        identity_source=self._identity_source,
                        tcp_source=self._tcp_source,clock=self._clock)
                    network=self._tcp.consume(observation)
                except Exception:
                    network=TcpReview('source_unavailable')
                if network.status not in ('baseline','routine','review'):
                    self._network_fault=network.status
            else:
                network=TcpReview(self._network_fault)
            process=self._process.poll()
            process_ok=process.status in ('routine','review','urgent_review')
            network_ok=network.status in ('baseline','routine','review')
            if not network_ok or (not process_ok and process.status!='starting'):
                visibility='degraded'
            elif process.status=='starting':
                visibility='starting'
            else:
                visibility='healthy'
            signals=[]
            if visibility=='healthy' and network.status=='review':
                if process.process is not None and process.process.status=='review':
                    signals.append('process_network_cooccurrence')
                    if process.security_events:
                        signals.append('three_source_cooccurrence')
                if process.security_events:
                    signals.append('network_security_cooccurrence')
            if process.status=='urgent_review' or process.security_tier=='urgent_review':
                priority='urgent_review'
            elif process.status=='review' or process.security_tier=='review' or network.status=='review':
                priority='review'
            else:
                priority='routine' if visibility=='healthy' else 'undetermined'
            authentication=None
            if self._authentication is not None:
                authentication=self._authentication.poll()
                if authentication.visibility!='limited':
                    visibility='degraded'
                    # Existing signals represent only the original sources.
                    signals.append('authentication_visibility_degraded')
                    if priority=='routine':
                        priority='undetermined'
                elif authentication.priority=='review':
                    if priority not in ('review','urgent_review'):
                        priority='review'
                    signals.append('authentication_failure_review')
                    # Asset-level observations in nearby review windows, not
                    # exact temporal correlation or process attribution.
                    if process_ok and network_ok:
                        if process.process is not None and process.process.status=='review':
                            signals.append('process_authentication_review')
                        if network.status=='review':
                            signals.append('network_authentication_review')
                if visibility=='healthy':
                    visibility='limited'
                    if priority=='routine':
                        priority='undetermined'
            # Triage is an additional presentation tier, not a change to
            # detection priority or the evidence. Never downgrade urgent,
            # degraded, authentication, or authenticated security reviews.
            triage=priority
            if (priority=='review' and visibility in ('healthy','limited')
                    and process_ok and network_ok
                    and process.process is not None and process.process.status=='review'
                    and process.security_events==0 and process.security_tier=='routine'
                    and network.status in ('baseline','routine')
                    and (authentication is None or
                         (authentication.visibility=='limited' and
                          authentication.priority=='undetermined'))
                    and process.process.signals
                    and set(process.process.signals)<=
                        {'appearance_burst','parent_pid_activity'}):
                triage='observe'
            return self._archive(EndpointReport(visibility,priority,process,network,
                                                tuple(signals),authentication,triage))

    def close(self,timeout=1):
        if type(timeout) not in (int,float) or not isfinite(timeout) or not 0<=timeout<=10:
            raise ValueError('invalid close timeout')
        with self._lock:
            self._closed=True
            try:
                joined=self._process.close(timeout)
            except BaseException:
                self._close_failed=True
                raise
            if not joined:
                self._close_failed=True
            return joined
