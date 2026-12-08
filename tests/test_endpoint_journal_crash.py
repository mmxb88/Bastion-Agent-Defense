"""Actual termination of a fixed benign child using temporary fixture stores.

Process termination after SQLite commit boundaries, not machine power loss.
No production paths, arbitrary executable or external targets.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from bastion.audit import Audit,AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport

KEY=b'a'*32
ANCHOR=b'b'*32
WITNESS=b'c'*32
ROOT=Path(__file__).resolve().parents[1]

_CHILD=r"""
import sys
from pathlib import Path
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReport

root=Path(sys.argv[1])
stage=sys.argv[2]
audit=Audit(root/'audit.db',b'a'*32,stream='endpoint',capacity=8)
primary=CheckpointStore(root/'primary.db',b'b'*32,instance='lab',stream='endpoint')
witness=CheckpointStore(root/'witness.db',b'c'*32,instance='lab',stream='endpoint')
journal=EndpointJournal.witnessed(audit,primary,witness,asset='lab')
def stop_here():
    print('BOUNDARY_READY',flush=True)
    sys.stdin.buffer.read(1)
    raise RuntimeError('parent must terminate child')
def pause_after(original):
    def wrapped(*args,**kw):
        result=original(*args,**kw)
        stop_here()
        return result
    return wrapped
if stage=='before':
    stop_here()
elif stage=='audit':
    audit.append=pause_after(audit.append)
elif stage=='witness':
    witness.advance=pause_after(witness.advance)
elif stage=='primary':
    primary.advance=pause_after(primary.advance)
elif stage!='complete':
    raise ValueError('invalid fixture stage')
journal.record(EndpointReport('degraded','urgent_review',triage='urgent_review'))
stop_here()
"""


class EndpointJournalCrashTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.journal=self.open_journal(initialize=True)
        self.first=self.journal.record(EndpointReport('limited','review',triage='review'))

    def open_journal(self,initialize=False):
        audit=Audit(self.root/'audit.db',KEY,stream='endpoint',capacity=8)
        primary=CheckpointStore(self.root/'primary.db',ANCHOR,instance='lab',
                                stream='endpoint',initialize=initialize)
        witness=CheckpointStore(self.root/'witness.db',WITNESS,instance='lab',
                                stream='endpoint',initialize=initialize)
        return EndpointJournal.witnessed(audit,primary,witness,asset='lab')

    def terminate_at(self,stage):
        from threading import Thread,Event
        child=subprocess.Popen([sys.executable,'-W','error','-c',_CHILD,str(self.root),stage],
            cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        ready=Event()
        lines=[]
        def receive():
            try:
                lines.append(child.stdout.readline())
            finally:
                ready.set()
        reader=Thread(target=receive,daemon=True)
        try:
            reader.start()
            self.assertTrue(ready.wait(15),'child boundary timeout')
            self.assertEqual(lines,[b'BOUNDARY_READY\n'] if sys.platform!='win32'
                             else [lines[0]],'child readiness missing')
            self.assertEqual(lines[0].strip(),b'BOUNDARY_READY')
            self.assertIsNone(child.poll())
            child.kill()
            child.wait(timeout=10)
            self.assertNotEqual(child.returncode,0)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            reader.join(5)
            child.stdin.close()
            child.stdout.close()
            child.stderr.close()
        print('ENDPOINT_CRASH_BOUNDARY='+stage,flush=True)

    def test_before_append_preserves_previous_head(self):
        self.terminate_at('before')
        self.assertEqual(self.open_journal().latest(),self.first)

    def test_after_audit_commit_refuses_unanchored_tail(self):
        self.terminate_at('audit')
        with self.assertRaises(AuditError):
            self.open_journal()

    def test_after_witness_commit_refuses_divergent_anchors(self):
        self.terminate_at('witness')
        with self.assertRaises(AuditError):
            self.open_journal()

    def test_after_primary_commit_recovers_exact_head(self):
        self.terminate_at('primary')
        latest=self.open_journal().latest()
        self.assertEqual((latest.sequence,latest.priority),(2,'urgent_review'))

    def test_after_completed_record_recovers_exact_head(self):
        self.terminate_at('complete')
        latest=self.open_journal().latest()
        self.assertEqual((latest.sequence,latest.visibility,latest.priority),
                         (2,'degraded','urgent_review'))
