"""CLI contracts and native private status publication qualification."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
from bastion.endpoint_review import EndpointReport
from bastion import windows_endpoint_cli as cli
from bastion import windows_endpoint_status as status

SID='S-1-5-80-1-2-3-4-5'
NAME='BastionLab'


class EndpointCliContracts(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.paths=tuple(self.root/x for x in ('state','keys','reports'))
        p=patch.object(cli,'_require_service_identity')
        self.identity=p.start()
        self.addCleanup(p.stop)

    def test_provision_is_explicit_and_deferred_to_scm(self):
        with patch.object(cli,'run_scm',return_value=0) as scm:
            with patch.object(cli.state,'provision') as provision:
                with patch.object(cli.status,'provision') as reports:
                    self.assertEqual(cli.run('provision',NAME,SID,'lab',*self.paths),0)
                    provision.assert_not_called()
                    self.assertTrue(scm.call_args.args[1]())
                    provision.assert_called_once_with(*self.paths[:2],SID,NAME,'lab')
                    reports.assert_called_once_with(self.paths[2])

    def test_run_never_provisions_missing_state(self):
        with patch.object(cli,'run_scm',return_value=0) as scm:
            with patch.object(cli.state,'provision') as provision:
                cli.run('run',NAME,SID,'lab',*self.paths)
                with self.assertRaises(FileNotFoundError):
                    scm.call_args.args[1]()
                provision.assert_not_called()
        self.assertEqual(list(self.root.iterdir()),[])

    def test_run_admits_and_releases_persistent_service(self):
        for p in self.paths:
            p.mkdir()
        service=Mock()
        service.admit.return_value=True
        service.inspect.return_value=True
        service.shutdown.return_value=True
        with patch.object(cli.status,'StatusSink') as sink:
            with patch.object(cli,'persistent_service',return_value=service) as factory:
                with patch.object(cli,'run_scm',return_value=0) as scm:
                    cli.run('run',NAME,SID,'lab',*self.paths)
                    _,admit,shutdown=scm.call_args.args
                    self.assertTrue(admit())
                    factory.assert_called_once_with(NAME,*self.paths[:2],SID,'lab',sink.return_value,history=True)
                    self.assertTrue(scm.call_args.kwargs['idle']())
                    self.assertTrue(shutdown())
                    service.shutdown.assert_called_once()

    def test_alias_and_nested_roots_refused(self):
        for paths in ((self.paths[0],self.paths[0],self.paths[2]),
                      (self.paths[0],self.paths[0]/'child',self.paths[2])):
            with self.assertRaises((ValueError,FileNotFoundError)):
                cli._locations(paths,new=True)

    def test_projection_never_exports_sensor_payload(self):
        report=EndpointReport('limited','review',signals=('private-fixture',),
                              triage='review',evidence='retained',evidence_sequence=1)
        result=status._encode(report)
        self.assertNotIn(b'private-fixture',result)
        self.assertEqual(json.loads(result)['evidence_sequence'],1)
        self.assertLess(len(result),512)
        with self.assertRaises(ValueError):
            status._encode(EndpointReport('healthy'))

@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeEndpointStatusTests(unittest.TestCase):
    def test_atomic_status_replacement_and_pending_refusal(self):
        from bastion.windows_owner import user_as_default_owner
        with tempfile.TemporaryDirectory() as tmp,user_as_default_owner():
            root=Path(tmp).resolve()/'reports'
            status.provision(root)
            sink=status.StatusSink(root)
            report=EndpointReport('limited','review',triage='review',evidence='retained',evidence_sequence=1)
            self.assertTrue(sink(report))
            self.assertEqual(json.loads((root/'status.json').read_bytes())['evidence_sequence'],1)
            prior=(root/'status.json').read_bytes()
            (root/'status.pending').write_bytes(b'fixture')
            self.assertFalse(sink(report))
            self.assertEqual((root/'status.json').read_bytes(),prior)
            with self.assertRaises(ValueError):
                status.StatusSink(root)
            print('ENDPOINT_STATUS_ATOMIC_REPLACE=OK',flush=True)
