"""Read-only observation scheduling: at most one in-flight worker per source.

A timed-out operation cannot be cancelled safely. Its result is discarded
and no replacement worker for that source starts until it has actually exited.
Other sources may continue. One trusted UI thread owns the scheduler.
"""
from queue import Empty,Queue
from threading import Thread
from math import isfinite


class ObservationWorkers:
    KEYS=('service','policy','distribution')

    def __init__(self):
        self._jobs={}

    @staticmethod
    def _run(fn,args,queue):
        try:
            result=fn(*args)
        except BaseException:
            result=None
        queue.put_nowait(result)

    def start(self,key,fn,args,now,timeout):
        if (key not in self.KEYS or not callable(fn) or type(args) is not tuple
                or not self._valid(now) or not self._valid(timeout) or not 0<timeout<=10):
            raise ValueError('invalid observation job')
        old=self._jobs.get(key)
        if old is not None:
            if old[0].is_alive():
                return False
            # A previously expired generation can never publish into a new one.
            del self._jobs[key]
        queue=Queue(maxsize=1)
        worker=Thread(target=self._run,args=(fn,args,queue),daemon=True)
        self._jobs[key]=(worker,queue,now,timeout,False)
        try:
            worker.start()
        except Exception:
            del self._jobs[key]
            return False
        return True

    @staticmethod
    def _valid(value):
        return type(value) in (int,float) and isfinite(value) and value>=0

    def poll(self,key,now):
        job=self._jobs.get(key)
        if job is None:
            return 'unavailable',None
        worker,queue,last,timeout,expired=job
        # Last is the start time; the UI enforces a separate clock high-water.
        if expired:
            return 'unavailable',None
        if not self._valid(now) or now<last or now-last>=timeout:
            self.expire(key)
            return 'unavailable',None
        try:
            result=queue.get_nowait()
        except Empty:
            return 'pending',None
        # Retain the thread record until actual exit, even after result delivery.
        self._jobs[key]=(worker,queue,last,timeout,True)
        return ('unavailable',None) if result is None else ('ready',result)

    def expire(self,key):
        job=self._jobs.get(key)
        if job is not None:
            self._jobs[key]=(*job[:4],True)
