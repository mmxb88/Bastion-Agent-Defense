"""Native storage test uses the runner identity, not a qualified SCM identity."""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bastion.audit import Audit,ZERO
from bastion.endpoint_review import EndpointReport
from bastion import windows_endpoint_state as state
from bastion import windows_endpoint_keys as keys


class EndpointStateContracts(unittest.TestCase):
    def test_existing_only_audit_never_creates_missing_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'audit.db'
            with self.assertRaises(sqlite3.Error):
                Audit(path,b'a'*32,stream='lab',existing_only=True)
            self.assertFalse(path.exists())
            Audit(path,b'a'*32,stream='lab')
            audit=Audit(path,b'a'*32,stream='lab',existing_only=True)
            self.assertEqual(audit.verify((0,ZERO)),(0,ZERO))
            path.unlink()
            with self.assertRaises(sqlite3.Error):
                audit.last_payload((0,ZERO))
            self.assertFalse(path.exists())
            with self.assertRaises(sqlite3.Error):
                audit.append(operation='test',asset='lab',actor='fixture',
                             outcome='review',checkpoint=(0,ZERO))
            self.assertFalse(path.exists())

    def test_existing_only_refuses_missing_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'audit.db'
            path.touch()
            with self.assertRaises(sqlite3.Error):
                Audit(path,b'a'*32,stream='lab',existing_only=True)
            self.assertEqual(path.stat().st_size,0)

    def test_separate_new_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for a,b in ((root/'a',root/'a'),(root/'a',root/'a'/'b')):
                with self.assertRaises((ValueError,FileNotFoundError)):
                    state._roots(a,b,new=True)
            self.assertEqual(state._roots(root/'a',root/'b',new=True),(root/'a',root/'b'))

    def test_missing_state_does_not_load_or_provision_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            with patch.object(state,'_require_service_identity'):
                with patch.object(keys,'load') as load:
                    with self.assertRaises(FileNotFoundError):
                        with state.open_state(root/'missing',root/'keys','sid','name','lab'):
                            self.fail('unexpected state')
                    load.assert_not_called()
            self.assertEqual(list(root.iterdir()),[])


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeEndpointStateTests(unittest.TestCase):
    def test_dpapi_witnessed_state_reopens_and_refuses_missing_files(self):
        from bastion.windows_owner import user_as_default_owner
        from bastion.windows_storage import current_sid
        sid=current_sid()
        # Only the identity predicate is substituted. Real DPAPI, ACLs,
        # SQLite, locking and purpose checks execute under the runner user.
        with tempfile.TemporaryDirectory() as tmp, user_as_default_owner():
            root=Path(tmp).resolve()
            evidence,secret_root=root/'state',root/'secrets'
            with patch.object(state,'_require_service_identity'),patch.object(keys,'_require_service_identity'):
                args=(evidence,secret_root,sid,'BastionLab','lab')
                state.provision(*args)
                protected=(secret_root/'endpoint.dpapi').read_bytes()
                with state.open_state(*args) as (journal,bundle):
                    first=journal.record(EndpointReport('limited','urgent_review',triage='urgent_review'))
                    self.assertEqual(first.sequence,1)
                    for value in (bundle.audit,bundle.primary,bundle.witness,bundle.telemetry):
                        self.assertNotIn(value,protected)
                    with self.assertRaises(OSError):
                        with state.open_state(*args):
                            self.fail('duplicate writer admitted')
                with state.open_state(*args) as (journal,reopened):
                    self.assertEqual(reopened,bundle)
                    self.assertEqual(journal.latest(),first)
                    second=journal.record(EndpointReport('degraded','review',triage='review'))
                    self.assertEqual(second.sequence,2)
                self.assertEqual((secret_root/'endpoint.dpapi').read_bytes(),protected)
                with self.assertRaises(ValueError):
                    state.provision(*args)
                (secret_root/'endpoint.dpapi').rename(secret_root/'saved.dpapi')
                with self.assertRaises(ValueError):
                    with state.open_state(*args):
                        self.fail('missing key admitted')
                self.assertFalse((secret_root/'endpoint.dpapi').exists())
                (secret_root/'saved.dpapi').rename(secret_root/'endpoint.dpapi')
                (evidence/'audit.db').rename(evidence/'audit.saved')
                with self.assertRaises(ValueError):
                    with state.open_state(*args):
                        self.fail('missing audit admitted')
                self.assertFalse((evidence/'audit.db').exists())
                (evidence/'audit.saved').rename(evidence/'audit.db')
                with state.open_state(*args) as (journal,_):
                    self.assertEqual(journal.latest(),second)
                print('ENDPOINT_DPAPI_STATE_REOPEN=OK',flush=True)
