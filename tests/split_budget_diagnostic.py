"""One-off synthetic HTTP diagnostic. Observe original decisions, never retry requests.

No policy, clock, timeout, assertion, or storage changes. Only aggregate status
and reason counters are emitted; no request data, credentials or raw database data.
"""
from collections import Counter
from threading import Lock
from time import perf_counter
import sqlite3
import sys
import unittest
from unittest.mock import patch
from bastion.durable import DurableContainment
from bastion.engine import Engine
from bastion.watchdog import Watchdog
from test_split_budget import SplitBudgetTests


def main():
    counts=Counter()
    lock=Lock()
    execute=DurableContainment._execute
    transaction=DurableContainment._execute_transaction
    decide=Engine.decide
    inspect=Watchdog.inspect
    def record(key):
        with lock:
            counts[key]+=1
    def wrapped_execute(self,*args,**kwargs):
        previous=sys.gettrace()
        started=perf_counter()
        def local_trace(frame,event,arg):
            if event=='exception':
                kind,exc,_=arg
                if isinstance(exc,sqlite3.Error):
                    code=getattr(exc,'sqlite_errorname','UNKNOWN')
                    if type(code) is not str or not code.startswith('SQLITE_'):
                        code='UNKNOWN'
                    record('durable_exception:'+code)
                elif isinstance(exc,(ValueError,OSError)):
                    record('durable_exception:'+kind.__name__)
            elif event=='return' and getattr(arg,'status',None)=='unavailable':
                values=frame.f_locals
                high,now=values.get('high'),values.get('now')
                if type(high) in (float,int) and type(now) in (float,int) and now<high:
                    record('durable_refusal:clock_regression')
                record('durable_refusal_line:'+str(frame.f_lineno))
            return local_trace
        def trace(frame,event,arg):
            return local_trace if frame.f_code in (execute.__code__,transaction.__code__) else None
        try:
            sys.settrace(trace)
            result=execute(self,*args,**kwargs)
        finally:
            sys.settrace(previous)
        elapsed=perf_counter()-started
        record('durable:'+result.status)
        record('durable_duration:'+('over_2s' if elapsed>=2 else 'over_1s' if elapsed>=1 else 'under_1s'))
        return result
    def wrapped_decide(self,*args,**kwargs):
        result=decide(self,*args,**kwargs)
        record('engine:'+result.reason)
        return result
    def wrapped_inspect(self,*args,**kwargs):
        result=inspect(self,*args,**kwargs)
        record('watchdog:'+result)
        return result
    with patch.object(DurableContainment,'_execute',wrapped_execute),patch.object(Engine,'decide',wrapped_decide),patch.object(Watchdog,'inspect',wrapped_inspect):
        suite=unittest.TestSuite(SplitBudgetTests('test_global_ceiling_remains') for _ in range(20))
        result=unittest.TextTestRunner(verbosity=2).run(suite)
    print('SPLIT_BUDGET_DIAGNOSTIC_COUNTS',dict(sorted(counts.items())),flush=True)
    return 0 if result.wasSuccessful() and result.testsRun==20 and not result.skipped else 1


if __name__=='__main__':
    raise SystemExit(main())
