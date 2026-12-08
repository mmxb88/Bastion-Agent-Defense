"""Native ACL tests, with a separate identity access test required afterward."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
from bastion import windows_status_access as access
from bastion import windows_endpoint_cli as cli
from bastion import windows_endpoint_status as status
from bastion.endpoint_review import EndpointReport

OWNER='S-1-5-80-1-2-3-4-5'
READER='S-1-5-21-1-2-3-1001'


class StatusAccessContracts(unittest.TestCase):
    def test_explicit_distinct_reader(self):
        self.assertEqual(access.validate(READER,OWNER),READER)
        for value in (OWNER,'S-1-1-0','S-1-5-18','S-1-5-32-545',
                      'S-1-5-21-4294967296-1-1-1001',None,"bad'"):
            with self.assertRaises(ValueError):
                access.validate(value,OWNER)

    def test_reader_bound_to_provision_and_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            paths=tuple(root/x for x in ('state','keys','status'))
            with patch.object(cli,'_require_service_identity'),patch.object(cli,'run_scm',return_value=0) as scm:
                with patch.object(cli.state,'provision') as provision,patch.object(cli.status,'provision') as report:
                    cli.run('provision','BastionLab',OWNER,'lab',*paths,reader=READER)
                    self.assertTrue(scm.call_args.args[1]())
                    provision.assert_called_once_with(*paths[:2],OWNER,'BastionLab','lab')
                    report.assert_called_once_with(paths[2],reader=READER)
                for p in paths:
                    p.mkdir()
                service=Mock()
                service.admit.return_value=True
                with patch.object(cli.status,'StatusSink') as sink,patch.object(cli,'persistent_service',return_value=service):
                    cli.run('run','BastionLab',OWNER,'lab',*paths,reader=READER)
                    self.assertTrue(scm.call_args.args[1]())
                    sink.assert_called_once_with(paths[2],reader=READER)

@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeStatusAccessTests(unittest.TestCase):
    def test_exact_acl_survives_publication_and_refuses_drift(self):
        from bastion.windows_owner import user_as_default_owner
        from bastion.windows_storage import create_root,check_root,current_sid
        from bastion.windows_acl import _run,_WIDEN
        with tempfile.TemporaryDirectory() as tmp,user_as_default_owner():
            root=Path(tmp).resolve()
            private=root/'private'
            create_root(private)
            reader='S-1-5-80-1-2-3-4-5'
            self.assertNotEqual(current_sid(),reader)
            projection=root/'status'
            status.provision(projection,reader=reader)
            access.check(projection,reader)
            check_root(private)
            with self.assertRaises(ValueError):
                status.StatusSink(projection)
            sink=status.StatusSink(projection,reader=reader)
            report=EndpointReport('limited','review',triage='review',evidence='retained',evidence_sequence=1)
            self.assertTrue(sink(report))
            access.check(projection,reader)
            check_root(private)
            _run(projection/'status.json',_WIDEN)
            self.assertFalse(sink(report))
            with self.assertRaises(ValueError):
                status.StatusSink(projection,reader=reader)
            print('ENDPOINT_STATUS_OPERATOR_ACL=OK',flush=True)
