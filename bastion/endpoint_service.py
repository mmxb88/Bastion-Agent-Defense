"""V86 service candidate: periodic observation, not automatic containment.

One trusted SCM owner calls admit, inspect and shutdown serially. Report
delivery and journal verification are mandatory in this profile. Blocking
sensor or witness I/O cannot be interrupted by the service deadlines.
Late healthy results are not delivered as current; retained journal findings
remain available, and a failed service does not claim a clean shutdown.
"""
from math import isfinite
from time import monotonic,sleep
from .endpoint_review import EndpointReview,EndpointReport


class EndpointService:
    def __init__(self,review,report,*,startup_timeout=10,
                 clock=monotonic,wait=sleep,inspection_timeout=60):
        if (type(review) is not EndpointReview or not callable(report)
                or type(startup_timeout) not in (int,float)
                or not isfinite(startup_timeout) or not .1<=startup_timeout<=60
                or type(inspection_timeout) not in (int,float)
                or not isfinite(inspection_timeout) or not .1<=inspection_timeout<=300
                or not callable(clock) or not callable(wait)):
            raise ValueError('invalid endpoint service configuration')
        self._review,self._report=review,report
        self._timeout,self._clock,self._wait=startup_timeout,clock,wait
        self._inspection_timeout=inspection_timeout
        self._state='new'
        self._last_clock=None
        self._closed=False

    @property
    def state(self):
        return self._state

    def _now(self):
        value=self._clock()
        if (type(value) not in (int,float) or not isfinite(value) or value<0
                or (self._last_clock is not None and value<self._last_clock)):
            raise RuntimeError('invalid service clock')
        self._last_clock=value
        return value

    def _before_deadline(self,deadline):
        if self._now()>=deadline:
            raise RuntimeError('endpoint observation deadline exceeded')

    def _sample(self,deadline):
        self._before_deadline(deadline)
        result=self._review.poll()
        if type(result) is not EndpointReport:
            raise RuntimeError('invalid endpoint report')
        # Deliver a confirmed degraded report even after the budget expires.
        # Never deliver a late nominal report as a fresh observation.
        if result.visibility!='degraded':
            self._before_deadline(deadline)
        if self._report(result) is not True:
            raise RuntimeError('report delivery uncertain')
        if (result.visibility not in ('starting','healthy','limited')
                or result.evidence not in ('verified','retained','unchanged')):
            raise RuntimeError('endpoint visibility or evidence unavailable')
        self._before_deadline(deadline)
        return result

    def _close(self):
        if self._closed:
            return
        self._closed=True
        if self._review.close(2) is not True:
            raise RuntimeError('endpoint shutdown uncertain')

    def admit(self,*,deadline=None):
        if self._state!='new':
            raise RuntimeError('endpoint service cannot restart')
        self._state='starting'
        try:
            own_deadline=self._now()+self._timeout
            if deadline is not None:
                if type(deadline) not in (int,float) or not isfinite(deadline):
                    raise ValueError('invalid absolute admission deadline')
                own_deadline=min(own_deadline,deadline)
            deadline=own_deadline
            self._before_deadline(deadline)
            self._review.start()
            while True:
                result=self._sample(deadline)
                if result.visibility in ('healthy','limited'):
                    self._state='running'
                    return True
                remaining=deadline-self._now()
                if remaining<=0:
                    raise RuntimeError('endpoint baseline unavailable')
                self._wait(min(.02,remaining))
        except BaseException:
            self._state='fault'
            self._close()
            raise

    def inspect(self):
        if self._state!='running':
            raise RuntimeError('endpoint service not running')
        try:
            deadline=self._now()+self._inspection_timeout
            result=self._sample(deadline)
            if result.visibility=='starting':
                raise RuntimeError('endpoint baseline lost')
            # Urgent review is an alert, not a sensor failure or authorization.
            return True
        except BaseException:
            self._state='fault'
            raise

    def shutdown(self):
        if self._state not in ('running','fault'):
            raise RuntimeError('endpoint service not admitted')
        failed=self._state=='fault'
        try:
            self._close()
        except BaseException:
            self._state='fault'
            raise
        if failed:
            raise RuntimeError('endpoint service fault; no clean shutdown')
        self._state='stopped'
        return True


def run_endpoint_scm(name,review,report,*,interval=5,startup_timeout=10):
    """Explicit SCM entry with caller-owned, provisioned review and report sink."""
    from .windows_scm import run_scm
    if (type(interval) not in (int,float) or not isfinite(interval)
            or not .1<=interval<=60):
        raise ValueError('invalid endpoint service interval')
    service=EndpointService(review,report,startup_timeout=startup_timeout)
    return run_scm(name,service.admit,service.shutdown,
                   idle=service.inspect,interval=interval)
