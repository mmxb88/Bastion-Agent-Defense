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
from .windows_tcp_sensor import tcp_inventory,MAX_ENDPOINTS
from .windows_host_tcp_review import HostTcpReview
from .file_integrity_review import FileIntegrityReview,FileIntegrityMonitor
from .persistence_review import PersistenceSensors,PersistenceSummary
from .alert_categories import categories
from .protected_file_review import ProtectedFileMonitor,ProtectedFileReview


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
    host_tcp: HostTcpReview | None = None
    integrity: FileIntegrityReview | None = None
    persistence: PersistenceSummary | None = None
    protected_files: ProtectedFileReview | None = None


class EndpointReview:
    """Review-only session; no raw endpoint data in the combined report."""
    def __init__(self, asset, collectors, *, audience, monitor, identity,
                 family=4, window=30, peer_threshold=20, burst=20,
                 parent_burst=10, churn=20, wall_clock=time,
                 identity_source=inspect_identity, tcp_source=tcp_inventory,
                 authentication_monitor=None, journal=None, host_tcp_source=None, integrity_monitor=None, persistence_sensors=None, protected_files=None):
        if (type(monitor) is not ProcessMonitor
                or type(identity) is not ProcessIdentity
                or not callable(identity_source) or not callable(tcp_source)
                or (protected_files is not None and type(protected_files) is not ProtectedFileMonitor)
                or (persistence_sensors is not None and type(persistence_sensors) is not PersistenceSensors)
                or (integrity_monitor is not None and type(integrity_monitor) is not FileIntegrityMonitor)
                or (host_tcp_source is not None and not callable(host_tcp_source))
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
        self._host_tcp_source=host_tcp_source
        self._host_tcp_fault=False
        self._authentication=authentication_monitor
        self._integrity=integrity_monitor
        self._persistence=persistence_sensors
        self._protected_files=protected_files
        # Combined signals are edge notifications, not persistent alert state.
        self._protected_cooccurrences=set()
        self._correlation_clock=clock
        self._correlation_last=None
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
            summary=(report.visibility,report.priority,report.triage,categories(report))
            if summary==self._last_archived:
                if (latest is None or latest.sequence!=self._last_sequence or
                    (latest.visibility,latest.priority,latest.triage,latest.categories)!=summary):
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

    def _host_network(self):
        if self._host_tcp_source is None:
            return None
        if self._host_tcp_fault:
            return HostTcpReview('inventory_unavailable')
        try:
            report=self._host_tcp_source()
            if (type(report) is not HostTcpReview or report.status not in ('observed','review')
                    or any(type(n) is not int or not 0<=n<=bound for n,bound in (
                        (report.ipv4_established,MAX_ENDPOINTS),(report.ipv6_established,MAX_ENDPOINTS),
                        (report.listeners,2*MAX_ENDPOINTS),(report.peer_groups_review,2*MAX_ENDPOINTS)))
                    or report.ipv4_established+report.ipv6_established+report.listeners>2*MAX_ENDPOINTS
                    or report.peer_groups_review*2>report.ipv4_established+report.ipv6_established
                    or (report.status=='review')!=(report.peer_groups_review>0)):
                raise ValueError('invalid host network observation')
            return report
        except Exception:
            self._host_tcp_fault=True
            return HostTcpReview('inventory_unavailable')

    def _correlation_sample(self):
        try:
            now=self._correlation_clock()
            if (type(now) not in (int,float) or not isfinite(now) or now<0
                    or (self._correlation_last is not None and now<self._correlation_last)):
                return None
            self._correlation_last=now
            return now
        except Exception:
            return None

    def poll(self):
        with self._lock:
            if self._closed:
                return EndpointReport('degraded' if self._close_failed else 'stopped')
            if not self._started:
                return EndpointReport('new')
            correlation_started=self._correlation_sample()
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
            host_tcp=self._host_network()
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
            partial_review=(process.status=='process_visibility_uncertain'
                            and process.process is not None
                            and process.process.status=='visibility_uncertain'
                            and bool(process.process.signals))
            if partial_review:
                signals.append('process_partial_observations_review')
            if process.status=='urgent_review' or process.security_tier=='urgent_review':
                priority='urgent_review'
            elif partial_review or process.status=='review' or process.security_tier=='review' or network.status=='review':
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
            if host_tcp is not None:
                if host_tcp.status not in ('observed','review'):
                    visibility='degraded'
                    signals.append('host_tcp_visibility_degraded')
                    if priority=='routine':
                        priority='undetermined'
                else:
                    # Host TCP tables are incomplete observations, never attribution.
                    if visibility=='healthy':
                        visibility='limited'
                        if priority=='routine':
                            priority='undetermined'
                    if host_tcp.status=='review':
                        if priority!='urgent_review':
                            priority='review'
                        signals.append('host_tcp_peer_diversity_review')
                        if visibility!='degraded' and process_ok and network_ok:
                            if process.process is not None and process.process.status=='review':
                                signals.append('host_tcp_process_cooccurrence')
                            if authentication is not None and authentication.priority=='review':
                                signals.append('host_tcp_authentication_cooccurrence')
            integrity=None
            if self._integrity is not None:
                integrity=self._integrity.poll()
                if integrity.status!='matched':
                    visibility='degraded'
                    signals.append('installed_file_integrity_'+integrity.status)
                    if integrity.status=='changed':
                        priority='urgent_review'
                    elif priority=='routine':
                        priority='undetermined'
            persistence=None
            persistence_changed=False
            persistence_fresh_changed=False
            if self._persistence is not None:
                persistence=self._persistence.poll()
                if persistence.status=='unavailable':
                    visibility='degraded'
                    signals.append('persistence_visibility_degraded')
                    if priority=='routine':
                        priority='undetermined'
                elif visibility=='healthy':
                    visibility='limited'
                    if priority=='routine':
                        priority='undetermined'
                for label,observation in (('startup',persistence.startup),
                                          ('service',persistence.services),
                                          ('task',persistence.tasks)):
                    if observation.status=='review':
                        persistence_changed=True
                        persistence_fresh_changed=True
                        signals.append(label+'_configuration_changed')
                for source in persistence.reference_changed:
                    persistence_changed=True
                    cached=source=='tasks' and persistence.tasks.status=='cached'
                    signals.append(source+'_reference_changed'+('_cached' if cached else ''))
                    if not cached:
                        persistence_fresh_changed=True
                if persistence_changed:
                    if priority!='urgent_review':
                        priority='review'
                    if persistence_fresh_changed and visibility!='degraded' and process_ok and network_ok:
                        if host_tcp is not None and host_tcp.status=='review':
                            signals.append('persistence_network_cooccurrence')
                        if authentication is not None and authentication.priority=='review':
                            signals.append('persistence_authentication_cooccurrence')
            protected=None
            protected_changed=False
            if self._protected_files is not None:
                protected=self._protected_files.poll()
                if protected.status=='unavailable':
                    visibility='degraded'
                    signals.append('protected_files_visibility_degraded')
                    if priority=='routine':
                        priority='undetermined'
                if protected.policy_fault:
                    visibility='degraded'
                    priority='urgent_review'
                    signals.append('protected_policy_integrity_unavailable')
                if protected.changed or protected.missing:
                    protected_changed=True
                    signals.append('protected_files_reference_changed')
                    if priority!='urgent_review':
                        priority='review'
                if protected.critical_drift:
                    priority='urgent_review'
                    signals.append('critical_configuration_reference_changed')
                if visibility=='healthy':
                    visibility='limited'
                    if priority=='routine':
                        priority='undetermined'
            correlation_finished=self._correlation_sample()
            # Bound the span of the current observation cycle. This is not
            # an event timestamp or evidence of chronological attack order.
            correlation_timely=(correlation_started is not None and correlation_finished is not None
                                and 0<=correlation_finished-correlation_started<=10)
            # Correlate a rolling process activity review with an independently
            # observed persistence change, not a cached or merely pinned drift.
            # Require final visibility after all enabled sensors are evaluated.
            # This is asset-level cooccurrence, never process attribution.
            if (correlation_timely and visibility in ('healthy','limited') and process_ok and network_ok
                    and process.process is not None and process.process.status=='review'
                    and persistence is not None
                    and any(item.status=='review' for item in
                            (persistence.startup,persistence.services,persistence.tasks))):
                signals.append('process_persistence_cooccurrence')
            # Independently confirmed protected-file drift may coincide with
            # process and network review. Unavailable or partial observations
            # never create a new combined signal. No causal attribution.
            if (correlation_timely and visibility in ('healthy','limited') and process_ok and network_ok
                    and protected is not None and protected.status=='review'
                    and not protected.policy_fault and protected_changed):
                process_review=(process.process is not None and process.process.status=='review')
                network_review=(network.status=='review' or
                                (host_tcp is not None and host_tcp.status=='review'))
                combined=[]
                if process_review:
                    combined.append('process_protected_files_cooccurrence')
                if network_review:
                    combined.append('network_protected_files_cooccurrence')
                if process_review and network_review:
                    combined.append('process_network_protected_files_cooccurrence')
                for signal in combined:
                    if signal not in self._protected_cooccurrences:
                        signals.append(signal)
                        self._protected_cooccurrences.add(signal)
            elif (correlation_timely and protected is not None and protected.status=='matched'
                    and not protected.policy_fault and not protected_changed
                    and visibility in ('healthy','limited')):
                # Only a confirmed match rearms the episode. Sensor loss
                # cannot masquerade as resolution. Independent findings
                # remain visible on every poll, including urgent drift.
                self._protected_cooccurrences.clear()
            # Triage is an additional presentation tier, not a change to
            # detection priority or the evidence. Never downgrade urgent,
            # degraded, authentication, or authenticated security reviews.
            triage=priority
            if (correlation_timely and priority=='review' and visibility in ('healthy','limited')
                    and process_ok and network_ok
                    and process.process is not None and process.process.status=='review'
                    and process.security_events==0 and process.security_tier=='routine'
                    and network.status in ('baseline','routine')
                    and (host_tcp is None or host_tcp.status=='observed')
                    and not persistence_changed and not protected_changed
                    and (authentication is None or
                         (authentication.visibility=='limited' and
                          authentication.priority=='undetermined'))
                    and process.process.signals
                    and set(process.process.signals)<=
                        {'appearance_burst','parent_pid_activity'}):
                triage='observe'
            return self._archive(EndpointReport(visibility,priority,process,network,
                                                tuple(signals),authentication,triage,host_tcp=host_tcp,integrity=integrity,persistence=persistence,protected_files=protected))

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
