"""Lifecycle fixtures; dedicated SCM restart qualification is separate."""
from contextlib import contextmanager
import unittest
from unittest.mock import patch,Mock
from bastion import windows_endpoint_host as host


class PersistentEndpointHostTests(unittest.TestCase):
    def setUp(self):
        self.events=[]
        self.service=Mock()
        self.service.admit.return_value=True
        self.service.inspect.return_value=True
        self.service.shutdown.return_value=True
        self.builder=Mock(return_value=object())
        self.report=Mock(return_value=True)
        self.final_fault=False
        @contextmanager
        def opener():
            self.events.append('open')
            try:
                yield 'journal','keys'
                self.events.append('verified')
                if self.final_fault:
                    raise RuntimeError('final verification failed')
            finally:
                self.events.append('release')
        self.opener=opener
        p=patch.object(host,'EndpointService',return_value=self.service)
        p.start()
        self.addCleanup(p.stop)
        self.wrapper=host.PersistentEndpointService(opener,self.builder,self.report)

    def test_success_holds_lease_until_clean_shutdown(self):
        self.assertTrue(self.wrapper.admit())
        self.builder.assert_called_once_with('journal','keys')
        self.assertEqual(self.events,['open'])
        self.assertTrue(self.wrapper.inspect())
        self.assertTrue(self.wrapper.shutdown())
        self.assertEqual(self.events,['open','verified','release'])
        self.assertEqual(self.wrapper.state,'stopped')
        with self.assertRaises(RuntimeError):
            self.wrapper.admit()

    def test_admission_failure_releases_without_clean_verification(self):
        self.service.admit.side_effect=RuntimeError('admission refused')
        with self.assertRaises(RuntimeError):
            self.wrapper.admit()
        self.assertEqual(self.events,['open','release'])
        self.assertEqual(self.wrapper.state,'fault')

    def test_builder_failure_releases_lease(self):
        self.builder.side_effect=ValueError('builder refused')
        with self.assertRaises(ValueError):
            self.wrapper.admit()
        self.assertEqual(self.events,['open','release'])

    def test_periodic_failure_prevents_clean_shutdown(self):
        self.wrapper.admit()
        self.service.inspect.side_effect=RuntimeError('visibility lost')
        with self.assertRaises(RuntimeError):
            self.wrapper.inspect()
        with self.assertRaises(RuntimeError):
            self.wrapper.shutdown()
        self.assertEqual(self.events,['open','release'])
        self.assertEqual(self.wrapper.state,'fault')

    def test_shutdown_failure_releases_without_clean_verification(self):
        self.wrapper.admit()
        self.service.shutdown.side_effect=RuntimeError('sensor did not stop')
        with self.assertRaises(RuntimeError):
            self.wrapper.shutdown()
        self.assertEqual(self.events,['open','release'])
        self.assertEqual(self.wrapper.state,'fault')

    def test_final_verification_failure_is_not_clean_stop(self):
        self.wrapper.admit()
        self.final_fault=True
        with self.assertRaises(RuntimeError):
            self.wrapper.shutdown()
        self.assertEqual(self.events,['open','verified','release'])
        self.assertEqual(self.wrapper.state,'fault')

    def test_missing_state_never_builds_review(self):
        @contextmanager
        def missing():
            raise FileNotFoundError('state missing')
            yield
        wrapper=host.PersistentEndpointService(missing,self.builder,self.report)
        with self.assertRaises(FileNotFoundError):
            wrapper.admit()
        self.builder.assert_not_called()
        self.assertEqual(wrapper.state,'fault')
