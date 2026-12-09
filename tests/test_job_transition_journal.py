import json
import tempfile
import unittest
from pathlib import Path
from bastion.audit import Audit,ZERO
from bastion.containment import Scope
from bastion.job_transition_journal import JobTransitionJournal


class TransitionJournalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit=Audit(Path(tmp.name)/'audit.db',b'a'*32,stream='job-lab')
        self.cp=(0,ZERO)
        self.fail_at=None
        self.journal=JobTransitionJournal(self.audit,lambda:self.cp,self.advance)
        self.scope=Scope('lab','owned-worker')
        self.effects=[]

    def advance(self,old,new):
        if old!=self.cp or new[0]==self.fail_at:
            return False
        self.cp=new
        return True

    def rows(self):
        return [json.loads(raw) for _,raw in self.audit.recent_payloads(self.cp)]

    def test_verified_restrict_and_restore(self):
        for enabled in (True,False):
            self.journal.execute(self.scope,enabled,lambda:self.effects.append(enabled))
        self.assertEqual(self.effects,[True,False])
        self.assertEqual([(x[0],x[3]) for x in self.rows()],
            [('job_restrict','intent'),('job_restrict','result:verified'),
             ('job_restore','intent'),('job_restore','result:verified')])
        self.assertEqual(self.audit.verify(self.cp),self.cp)

    def test_intent_failure_prevents_effect_and_latches(self):
        self.fail_at=1
        with self.assertRaises(RuntimeError):
            self.journal.execute(self.scope,True,lambda:self.effects.append(True))
        self.assertEqual(self.effects,[])
        with self.assertRaises(RuntimeError):
            self.journal.execute(self.scope,True,lambda:self.effects.append(True))

    def test_outcome_failure_does_not_claim_rollback(self):
        self.fail_at=2
        with self.assertRaises(RuntimeError):
            self.journal.execute(self.scope,True,lambda:self.effects.append(True))
        self.assertEqual(self.effects,[True])
        self.assertEqual(self.cp[0],1)
        with self.assertRaises(ValueError):
            JobTransitionJournal(self.audit,lambda:self.cp,self.advance)

    def test_native_failure_records_uncertainty(self):
        def fail():
            raise OSError('private error')
        with self.assertRaises(OSError):
            self.journal.execute(self.scope,True,fail)
        self.assertEqual(self.rows()[-1][3],'result:uncertain')
        self.assertNotIn('private error',repr(self.rows()))
        with self.assertRaises(RuntimeError):
            self.journal.execute(self.scope,False,lambda:self.effects.append(False))
        self.assertEqual(self.effects,[])
