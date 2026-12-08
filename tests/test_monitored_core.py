"""Portable lifecycle contract for V83 monitored remote service."""
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from bastion.service_core import MonitoredCore
from bastion.windows_scm import supervise, RUNNING, STOPPED
from bastion import windows_remote_host as host


class MonitoredCoreTests(unittest.TestCase):
    def test_idle_failure_releases_without_publication(self):
        calls, statuses = [], []
        @contextmanager
        def opened(bind):
            def check():
                calls.append('idle')
                raise OSError('synthetic witness outage')
            bind(check)
            try:
                yield lambda: calls.append('publish') or True
            finally:
                calls.append('release')
        core = MonitoredCore(opened)
        self.assertEqual(supervise(core.admit, core.shutdown, Event(),
            lambda state, code: statuses.append((state, code)),
            idle=core.inspect, interval=.01), 1)
        self.assertIn((RUNNING, 0), statuses)
        self.assertEqual(statuses[-1], (STOPPED, 1))
        self.assertEqual(calls, ['idle', 'release'])

    def test_healthy_periodic_verification_and_clean_stop(self):
        stop, calls, statuses = Event(), [], []
        @contextmanager
        def opened(bind):
            def check():
                calls.append('idle')
                stop.set()
                return True
            bind(check)
            try:
                yield lambda: calls.append('publish') or True
            finally:
                calls.append('release')
        core = MonitoredCore(opened)
        self.assertEqual(supervise(core.admit, core.shutdown, stop,
            lambda state, code: statuses.append((state, code)),
            idle=core.inspect, interval=.01), 0)
        self.assertEqual(calls, ['idle', 'publish', 'release'])
        self.assertEqual(statuses[-1], (STOPPED, 0))
        with self.assertRaises(RuntimeError):
            core.inspect()

    def test_missing_binding_releases_without_publication(self):
        calls = []
        @contextmanager
        def opened(bind):
            try:
                yield lambda: calls.append('publish') or True
            finally:
                calls.append('release')
        core = MonitoredCore(opened)
        with self.assertRaises(RuntimeError):
            core.admit()
        self.assertEqual(calls, ['release'])

    def test_invalid_interval_refuses_before_admission(self):
        for interval in (False, 0, 301, float('nan')):
            with self.assertRaises(ValueError):
                supervise(lambda: self.fail('admission'), lambda: True, Event(),
                          lambda *args: None, idle=lambda: True, interval=interval)

    def test_explicit_monitored_host_dispatch(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state, secret, witness = [root / x for x in ('state','secret','witness')]
            for path in (state, secret, witness):
                path.mkdir()
            with patch.object(host, 'load') as load, patch.object(host, 'provider') as provider, \
                 patch.object(host, 'run_core_scm_remote') as old, \
                 patch.object(host, 'run_core_scm_monitored_remote', return_value=0) as active:
                self.assertEqual(host.run('Lab', state, secret, 'sid', witness,
                                 'localhost', 443, 'a'*64, monitored=True), 0)
                old.assert_not_called()
                active.assert_called_once_with('Lab', state, 'sid', provider.return_value, load.return_value)
