import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from bastion import windows_service_host as host
from bastion.windows_scm import PendingStatus, START_PENDING, RUNNING, STOP_PENDING, STOPPED


class HostTests(unittest.TestCase):
    def test_separate_roots_and_provider_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state, secrets = root / 'state', root / 'secret'
            state.mkdir()
            secrets.mkdir()
            with patch.object(host, 'provider') as provider, patch.object(host, 'run_core_scm', return_value=0) as scm:
                self.assertEqual(host.run('Lab', state, secrets, 'sid'), 0)
                provider.assert_called_once_with(secrets.resolve(), 'sid', 'Lab')
                scm.assert_called_once_with('Lab', state.resolve(), 'sid', provider.return_value)

    def test_invalid_roots_never_call_scm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            nested = root / 'nested'
            nested.mkdir()
            with patch.object(host, 'run_core_scm') as scm:
                for state, secrets in ((root, root), (root, nested), (nested, root), (Path('relative'), root)):
                    with self.assertRaises(ValueError):
                        host.run('Lab', state, secrets, 'sid')
                with self.assertRaises(FileNotFoundError):
                    host.run('Lab', nested, root / 'missing', 'sid')
                scm.assert_not_called()

    def test_alias_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state, secrets = root / 'state', root / 'secret'
            state.mkdir()
            secrets.mkdir()
            with patch.object(host, 'run_core_scm') as scm:
                with self.assertRaises(ValueError):
                    host.run('Lab', state / '..' / 'state', secrets, 'sid')
                scm.assert_not_called()

    def test_pending_progress_and_terminal_status(self):
        tracker = PendingStatus()
        self.assertEqual(tracker.report(START_PENDING, 0), (16, 2, 0, 0, 0, 1, 120000))
        self.assertEqual(tracker.progress()[-2:], (2, 120000))
        self.assertEqual(tracker.progress()[-2:], (3, 120000))
        self.assertEqual(tracker.report(RUNNING, 0), (16, 4, 1, 0, 0, 0, 0))
        self.assertIsNone(tracker.progress())
        self.assertEqual(tracker.report(STOP_PENDING, 0)[-2:], (1, 120000))
        self.assertEqual(tracker.progress()[-2:], (2, 120000))
        self.assertEqual(tracker.report(STOPPED, 1), (16, 1, 0, 1066, 1, 0, 0))
        self.assertIsNone(tracker.progress())

    def test_wait_hint_bounds(self):
        for value in (True, 999, 180001, '120000'):
            with self.assertRaises(ValueError):
                PendingStatus(value)

    def test_main_refusal_hides_exception(self):
        with patch.object(host, 'run', side_effect=ValueError('synthetic secret')):
            self.assertEqual(host.main(['--name', 'Lab', '--state', 'a', '--secret-dir', 'b', '--sid', 'sid']), 2)


if __name__ == '__main__':
    unittest.main()
