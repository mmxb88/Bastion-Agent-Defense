"""Laboratory coordination of independent, signed defensive controls.

No arbitrary processes, destinations or host-wide enforcement. Commands retain
their independent audiences and scopes. No transactional OS operation is
claimed. A partial restriction denies new operations via this facade; existing
sockets and operations outside the facade are not controlled.
"""
from contextlib import contextmanager
import socket
from threading import Lock
from time import monotonic,time
from .admin import Command
from .containment import Result
from .controlled_job import controlled_job_lab
from .managed_tcp import ManagedTcp,ConnectionResult


class _ControlledEndpoint:
    def __init__(self,job,tcp):
        self._job,self._tcp=job,tcp
        self._lock=Lock()
        self._fault=self._closed=False

    @property
    def process_scope(self):
        return self._job.scope

    @property
    def process_audience(self):
        return self._job.audience

    @property
    def tcp_scope(self):
        return self._tcp.scope

    @property
    def tcp_audience(self):
        return self._tcp.audience

    def _state(self):
        if self._closed or self._fault:
            return 'unavailable'
        try:
            p=self._job.poll()
            n=self._tcp.poll()
            if type(p) is not Result or type(n) is not Result:
                raise RuntimeError('invalid component result')
            process,network=p.status,n.status
            if process not in ('clear','restricted') or network not in ('clear','contained'):
                raise RuntimeError('uncertain component state')
            if process=='clear' and network=='clear':
                return 'clear'
            if process=='restricted' and network=='contained':
                return 'restricted'
            return 'partial'
        except Exception:
            self._fault=True
            return 'unavailable'

    def status(self):
        with self._lock:
            return self._state()

    def execute(self,command,tag):
        with self._lock:
            if self._state()=='unavailable':
                return Result('unavailable')
            if type(command) is not Command:
                return Result('invalid')
            if command.scope==self.process_scope:
                gate=self._job
            elif command.scope==self.tcp_scope:
                gate=self._tcp
            else:
                return Result('unauthorized')
            try:
                result=gate.execute(command,tag)
                if type(result) is not Result or result.status in ('unavailable','identity_uncertain'):
                    raise RuntimeError('uncertain command outcome')
                if self._state()=='unavailable':
                    return Result('unavailable')
                return result
            except Exception:
                self._fault=True
                return Result('unavailable')

    def connect(self):
        with self._lock:
            state=self._state()
            if state!='clear':
                return ConnectionResult('unavailable' if state=='unavailable' else 'denied')
            result=None
            try:
                result=self._tcp.connect()
                if type(result) is not ConnectionResult:
                    raise RuntimeError('invalid connection result')
                if not ((result.status=='connected' and type(result.connection) is socket.socket
                         and result.connection.fileno()!=-1)
                        or (result.status=='connect_failed' and result.connection is None)):
                    raise RuntimeError('uncertain connection outcome')
                if self._state()!='clear':
                    raise RuntimeError('post-connect state uncertain')
                return result
            except Exception:
                self._fault=True
                if type(result) is ConnectionResult and type(result.connection) is socket.socket:
                    try:
                        result.connection.close()
                    except OSError:
                        pass
                return ConnectionResult('unavailable')

    def probe(self):
        with self._lock:
            state=self._state()
            if state!='clear':
                return 'unavailable' if state=='unavailable' else 'denied'
            try:
                result=self._job.probe()
                if result!='allowed' or self._state()!='clear':
                    raise RuntimeError('uncertain probe outcome')
                return result
            except Exception:
                self._fault=True
                return 'unavailable'

    def _close(self):
        with self._lock:
            self._closed=True


@contextmanager
def controlled_endpoint_lab(asset,port,credentials,*,clock=monotonic,
                            wall_clock=time,max_ttl=30,monitor_interval=.1):
    """Own both controls; only fixed local TCP and benign native worker."""
    tcp=ManagedTcp(asset,port,credentials,clock=clock,wall_clock=wall_clock,max_ttl=max_ttl)
    try:
        with controlled_job_lab(asset,credentials,clock=clock,wall_clock=wall_clock,
                                max_ttl=max_ttl,monitor_interval=monitor_interval) as job:
            session=_ControlledEndpoint(job,tcp)
            try:
                yield session
            finally:
                session._close()
    finally:
        tcp.close()
