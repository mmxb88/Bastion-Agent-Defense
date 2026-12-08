import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from bastion.audit import Audit,AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport

KEY=b'a'*32
ANCHOR=b'b'*32
ALERT=EndpointReport('limited','urgent_review',triage='urgent_review')
FAULT=EndpointReport('degraded')


class EndpointJournalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/'audit.db'
        self.anchor=Path(tmp.name)/'anchor.db'
        self.store=CheckpointStore(self.anchor,ANCHOR,instance='lab',stream='endpoint',initialize=True)
        self.audit=Audit(self.db,KEY,stream='endpoint',capacity=3)
        self.journal=EndpointJournal(self.audit,self.store.read,self.store.advance,asset='lab')

    def reopen(self):
        store=CheckpointStore(self.anchor,ANCHOR,instance='lab',stream='endpoint')
        return EndpointJournal(Audit(self.db,KEY,stream='endpoint',capacity=3),
                               store.read,store.advance,asset='lab')

    def test_reopen_retains_summary(self):
        self.assertIsNone(self.journal.latest())
        first=self.journal.record(ALERT)
        self.assertEqual(first.sequence,1)
        self.assertEqual(self.reopen().latest(),first)
        self.assertEqual(self.journal.record(FAULT).sequence,2)
        self.assertEqual(self.reopen().latest().visibility,'degraded')

    def test_tamper_latches(self):
        self.journal.record(ALERT)
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("UPDATE audit SET payload='[]'")
        with self.assertRaises(AuditError):
            self.journal.latest()
        with self.assertRaises(AuditError):
            self.journal.record(ALERT)
        with self.assertRaises(AuditError):
            self.reopen()

    def test_truncation_detected(self):
        self.journal.record(ALERT)
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute('DELETE FROM audit')
        with self.assertRaises(AuditError):
            self.reopen()

    def test_unanchored_tail_requires_recovery(self):
        journal=EndpointJournal(self.audit,self.store.read,lambda old,new:False,asset='lab')
        with self.assertRaises(AuditError):
            journal.record(ALERT)
        with self.assertRaises(AuditError):
            journal.latest()
        with self.assertRaises(AuditError):
            self.reopen()

    def test_capacity_does_not_overwrite(self):
        for _ in range(3):
            last=self.journal.record(ALERT)
        with self.assertRaises(AuditError):
            self.journal.record(ALERT)
        self.assertEqual(self.reopen().latest(),last)

    def test_routine_not_archived(self):
        with self.assertRaises(ValueError):
            self.journal.record(EndpointReport('healthy','routine',triage='routine'))
        self.assertIsNone(self.journal.latest())

    def test_wrong_asset_refused_on_reopen(self):
        self.journal.record(ALERT)
        with self.assertRaises(AuditError):
            EndpointJournal(self.audit,self.store.read,self.store.advance,asset='other')


class AutomaticEndpointJournalTests(unittest.TestCase):
    def setUp(self):
        from bastion.endpoint_review import EndpointReview
        from bastion.process_monitor import ProcessMonitor
        from bastion.telemetry import Collector
        from bastion.windows_process_identity import ProcessIdentity
        from bastion.windows_process_sensor import ProcessSample
        from time import perf_counter,sleep
        self.clock,self.sleep=perf_counter,sleep
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/'audit.db'
        self.anchor=Path(tmp.name)/'anchor.db'
        self.store=CheckpointStore(self.anchor,ANCHOR,instance='lab',stream='endpoint',initialize=True)
        self.audit=Audit(self.db,KEY,stream='endpoint',capacity=8)
        self.journal=EndpointJournal(self.audit,self.store.read,self.store.advance,asset='lab')
        self.identity=ProcessIdentity(42,100)
        self.monitor=ProcessMonitor(interval=.01,observation_clock=perf_counter,
            source=lambda:(ProcessSample(42,1,'lab.exe'),))
        self.collectors={'sensor':Collector(KEY,frozenset({'lab'}),frozenset({'decoy_access'}))}
        self.session=EndpointReview('lab',self.collectors,audience='lab',monitor=self.monitor,
            identity=self.identity,identity_source=lambda pid:self.identity,tcp_source=lambda **kw:(),
            wall_clock=lambda:100,journal=self.journal)
        self.addCleanup(self.session.close)
        self.session.start()
        deadline=perf_counter()+3
        while perf_counter()<deadline:
            report=self.session.poll()
            if report.visibility=='healthy':
                self.assertEqual(report.evidence,'verified')
                break
            sleep(.02)
        else:
            self.fail('endpoint baseline unavailable')

    def admit_alert(self):
        from bastion.correlation import Event
        from bastion.telemetry import Envelope,sign
        e=Envelope('sensor','lab','one',100,Event('lab','fixture','decoy_access'))
        self.assertEqual(self.session.ingest(e,sign(e,KEY)).tier,'urgent_review')

    def test_automatic_retention_and_summary_coalescing(self):
        self.admit_alert()
        first=self.session.poll()
        self.assertEqual((first.priority,first.evidence,first.evidence_sequence),
                         ('urgent_review','retained',1))
        again=self.session.poll()
        self.assertEqual((again.evidence,again.evidence_sequence),('unchanged',1))
        store=CheckpointStore(self.anchor,ANCHOR,instance='lab',stream='endpoint')
        reopened=EndpointJournal(Audit(self.db,KEY,stream='endpoint',capacity=8),
                                 store.read,store.advance,asset='lab')
        self.assertEqual(reopened.latest().priority,'urgent_review')
        self.assertEqual(reopened.latest().sequence,1)

    def test_fault_transition_retained(self):
        self.admit_alert()
        self.session.poll()
        self.assertTrue(self.monitor.close())
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.evidence_sequence),
                         ('degraded','urgent_review',2))
        self.assertEqual(self.journal.latest().visibility,'degraded')

    def test_tamper_detected_even_without_alert(self):
        self.admit_alert()
        self.session.poll()
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("UPDATE audit SET payload='[]'")
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.evidence),
                         ('degraded','urgent_review','unavailable'))
        self.assertIn('endpoint_evidence_unavailable',report.signals)
        self.assertEqual(self.session.poll().evidence,'unavailable')

    def test_failed_advance_preserves_live_priority(self):
        self.journal._advance=lambda old,new:False
        self.admit_alert()
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.evidence),
                         ('degraded','urgent_review','unavailable'))
        self.assertEqual(self.session.poll().evidence,'unavailable')

    def test_wrong_asset_binding_refused(self):
        from bastion.endpoint_review import EndpointReview
        wrong=EndpointJournal(self.audit,self.store.read,self.store.advance,asset='other')
        with self.assertRaises(ValueError):
            EndpointReview('lab',self.collectors,audience='lab',monitor=self.monitor,
                           identity=self.identity,journal=wrong)


class WitnessedEndpointJournalTests(unittest.TestCase):
    def setUp(self):
        from shutil import copyfile
        self.copyfile=copyfile
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.paths=tuple(self.root/name for name in ('audit.db','primary.db','witness.db'))
        self.keys=(KEY,ANCHOR,b'c'*32)
        self.journal=self.open_journal(initialize=True)

    def open_journal(self,initialize=False):
        audit=Audit(self.paths[0],self.keys[0],stream='endpoint',capacity=8)
        primary,witness=(CheckpointStore(path,key,instance='lab',stream='endpoint',
                                         initialize=initialize)
                         for path,key in zip(self.paths[1:],self.keys[1:]))
        return EndpointJournal.witnessed(audit,primary,witness,asset='lab')

    def snapshot(self):
        for path in self.paths:
            self.copyfile(path,path.with_suffix('.old'))

    def rollback(self,paths):
        for path in paths:
            self.copyfile(path.with_suffix('.old'),path)

    def test_witness_retains_latest_head_after_reopen(self):
        self.journal.record(ALERT)
        second=self.journal.record(FAULT)
        self.assertEqual(self.open_journal().latest(),second)

    def test_coordinated_local_rollback_rejected(self):
        self.journal.record(ALERT)
        self.snapshot()
        self.journal.record(FAULT)
        self.rollback(self.paths[:2])
        with self.assertRaises(AuditError):
            self.open_journal()

    def test_all_three_rollback_negative_control(self):
        first=self.journal.record(ALERT)
        self.snapshot()
        self.journal.record(FAULT)
        self.rollback(self.paths)
        # Explicit boundary: a fresh coordinator cannot detect rollback of
        # every trusted store. Independent administration is necessary.
        self.assertEqual(self.open_journal().latest(),first)

    def test_witness_disappearance_latches(self):
        self.journal.record(ALERT)
        path=self.paths[2]
        self.copyfile(path,path.with_suffix('.saved'))
        path.unlink()
        with self.assertRaises(AuditError):
            self.journal.latest()
        self.copyfile(path.with_suffix('.saved'),path)
        with self.assertRaises(AuditError):
            self.journal.latest()
        self.assertEqual(self.open_journal().latest().priority,'urgent_review')

    def test_partial_anchor_commit_requires_reconciliation(self):
        audit=Audit(self.paths[0],KEY,stream='endpoint',capacity=8)
        primary=CheckpointStore(self.paths[1],ANCHOR,instance='lab',stream='endpoint')
        witness=CheckpointStore(self.paths[2],self.keys[2],instance='lab',stream='endpoint')
        journal=EndpointJournal.witnessed(audit,primary,witness,asset='lab')
        primary.advance=lambda old,new:False
        with self.assertRaises(AuditError):
            journal.record(ALERT)
        self.assertEqual(primary.read()[0],0)
        self.assertEqual(witness.read()[0],1)
        with self.assertRaises(AuditError):
            self.open_journal()
