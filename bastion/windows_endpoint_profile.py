"""Explicit Windows observation profile for a pre-provisioned service identity.

No service registration, token mutation, log ACL changes, automatic containment,
secret provisioning or alternate identity. Journal and report sink are supplied
by a trusted owner. Host TCP tables are separate from selected-instance TCP observations.
"""
import ctypes
import re
import sys
from time import perf_counter
from .authentication_review import AuthenticationMonitor
from .endpoint_journal import EndpointJournal
from .endpoint_review import EndpointReview
from .endpoint_service import run_endpoint_scm
from .process_monitor import ProcessMonitor
from .windows_process_identity import inspect_identity
from .windows_host_tcp_review import sample as sample_host_tcp
from .persistence_review import PersistenceSensors
from .windows_storage import current_sid


def _require_service_identity(expected_sid):
    if (type(expected_sid) is not str
            or not re.fullmatch(r'S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}',expected_sid)):
        raise ValueError('dedicated virtual service SID required')
    if sys.platform!='win32':
        raise RuntimeError('native Windows required')
    if current_sid()!=expected_sid or ctypes.WinDLL('shell32').IsUserAnAdmin():
        raise RuntimeError('dedicated non-administrative identity required')


def build_review(asset,collectors,*,audience,expected_sid,pid,journal,
                 process_interval=1,integrity_monitor=None,persistence_reference=None,protected_files=None):
    """Native process inventory, selected TCP, dual-stack host TCP and Security snapshots.

    No privilege grant is attempted. Authentication access refusal is reported
    as degraded by EndpointReview and prevents successful service admission.
    """
    if type(journal) is not EndpointJournal or journal.asset!=asset:
        raise ValueError('pre-provisioned endpoint journal required')
    _require_service_identity(expected_sid)
    identity=inspect_identity(pid)
    monitor=ProcessMonitor(interval=process_interval,observation_clock=perf_counter)
    return EndpointReview(asset,collectors,audience=audience,monitor=monitor,
                          identity=identity,journal=journal,
                          authentication_monitor=AuthenticationMonitor(),
                          host_tcp_source=sample_host_tcp,integrity_monitor=integrity_monitor,
                          persistence_sensors=PersistenceSensors(reference=persistence_reference),
                          **({'protected_files':protected_files} if protected_files is not None else {}))


def run_profile(name,asset,collectors,*,audience,expected_sid,pid,journal,report,
                process_interval=1,review_interval=5,startup_timeout=30):
    """Explicit SCM entry; caller must provide valid credentials and storage."""
    review=build_review(asset,collectors,audience=audience,expected_sid=expected_sid,
                        pid=pid,journal=journal,process_interval=process_interval)
    return run_endpoint_scm(name,review,report,interval=review_interval,
                            startup_timeout=startup_timeout)
