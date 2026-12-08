"""One-off synthetic HTTP diagnostic. Observe original decisions, never retry requests.

No policy, clock, timeout, assertion, or storage changes. Only aggregate status
and reason counters are emitted; no request data, credentials or raw database data.
"""
from collections import Counter
from threading import Lock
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
    decide=Engine.decide
    inspect=Watchdog.inspect
    def record(key):
        with lock:
            counts[key]+=1
    def wrapped_execute(self,*args,**kwargs):
        result=execute(self,*args,**kwargs)
        record('durable:'+result.status)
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
