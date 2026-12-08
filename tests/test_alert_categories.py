import json
import tempfile
import unittest
from pathlib import Path
from bastion.audit import Audit,AuditError
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal,RetainedAlert
from bastion.endpoint_review import EndpointReport
from bastion.windows_host_tcp_review import HostTcpReview
from bastion.file_integrity_review import FileIntegrityReview
from bastion.windows_endpoint_status import _encode
from bastion.windows_endpoint_observer import decode,Observation,ServiceState
from bastion.windows_endpoint_gui import presentation
from bastion.alert_categories import categories


class CategoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.audit=Audit(self.root/'audit.db',b'a'*32,stream='endpoint')
        self.anchor=CheckpointStore(self.root/'anchor.db',b'b'*32,instance='lab',stream='endpoint',initialize=True)
        self.journal=EndpointJournal(self.audit,self.anchor.read,self.anchor.advance,asset='lab')

    def test_legacy_and_new_records_reopen(self):
        cp=self.anchor.read()
        new=self.audit.append(operation='endpoint_review',asset='lab',actor='asset-summary',
                              outcome='limited:review:review',checkpoint=cp)
        self.assertTrue(self.anchor.advance(cp,new))
        self.assertEqual(self.journal.latest().categories,0)
        report=EndpointReport('limited','review',triage='review',host_tcp=HostTcpReview('review',40,0,0,1))
        entry=self.journal.record(report)
        self.assertEqual(entry.categories,2)
        reopened=EndpointJournal(self.audit,self.anchor.read,self.anchor.advance,asset='lab')
        self.assertEqual(tuple(a.categories for a in reopened.recent()),(0,2))

    def test_integrity_and_visibility_categories(self):
        report=EndpointReport('degraded','urgent_review',triage='urgent_review',integrity=FileIntegrityReview('changed'))
        self.assertEqual(categories(report),264)
        self.assertEqual(self.journal.record(report).categories,264)

    def test_invalid_authenticated_category_refused(self):
        cp=self.anchor.read()
        new=self.audit.append(operation='endpoint_review',asset='lab',actor='asset-summary',
                              outcome='limited:review:review:400',checkpoint=cp)
        self.assertTrue(self.anchor.advance(cp,new))
        with self.assertRaises(AuditError):
            self.journal.latest()

    def test_projection_mixed_history(self):
        old=RetainedAlert('limited','review','review',1)
        new=RetainedAlert('degraded','urgent_review','urgent_review',2,264)
        report=EndpointReport('degraded','urgent_review',triage='urgent_review',evidence='retained',evidence_sequence=2)
        raw=_encode(report,history=(old,new))
        self.assertEqual(json.loads(raw)['schema'],4)
        status=decode(raw)
        self.assertEqual(status.history,(old,new))
        fields=presentation(Observation(ServiceState('stopped'),status,'historical'))
        self.assertEqual(fields['history_rows'][0][-1],'Integrity, Visibility')
        self.assertEqual(fields['history_rows'][1][-1],'Unspecified')

    def test_invalid_projected_category_refused(self):
        report=EndpointReport('limited','review',triage='review',evidence='retained',evidence_sequence=1)
        raw=_encode(report,history=(RetainedAlert('limited','review','review',1,2),))
        for value in (True,-1,1024,'raw'):
            data=json.loads(raw)
            data['history'][0]['categories']=value
            with self.assertRaises(ValueError):
                decode(json.dumps(data).encode('ascii'))
