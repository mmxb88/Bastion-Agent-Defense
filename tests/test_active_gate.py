"""Real local HTTP and worker-health enforcement, with synthetic identities."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from bastion.active_gate import ActiveGate
from bastion.runtime import RuntimeHealth
from bastion.visibility import Visibility
from bastion.containment import Scope
import test_runtime as fixture


class ActiveRuntimeTests(unittest.TestCase):
    setUp = fixture.RuntimeTests.setUp
    open = fixture.RuntimeTests.open
    new = fixture.RuntimeTests.new
    event = fixture.RuntimeTests.event
    publish = fixture.RuntimeTests.publish
    configure = fixture.RuntimeTests.configure
    app = fixture.RuntimeTests.app
    start = fixture.RuntimeTests.start
    until = fixture.RuntimeTests.until
    listen = fixture.RuntimeTests.listen
    request = fixture.RuntimeTests.request

    def ready(self):
        self.configure()
        runtime = self.start(allow_empty=True)
        gate = ActiveGate(runtime)
        self.until(lambda: gate.inspect() == 'healthy')
        self.listen(SimpleNamespace(app=gate))
        return runtime, gate

    def test_real_http_and_existing_containment(self):
        runtime, gate = self.ready()
        self.assertEqual(self.request('bob')[0], 200)
        self.assertEqual(self.backend.approve(Scope('api','alice'),30,approval_id='test').status, 'contained')
        self.assertEqual(self.request('alice')[0], 403)
        self.assertEqual(self.request()[0], 403)
        self.assertEqual(gate.inspect(), 'healthy')

    def test_real_backup_failure_blocks_new_requests(self):
        runtime, gate = self.ready()
        self.assertEqual(self.request('bob')[0], 200)
        self.store._advance = lambda old, new: False
        self.until(lambda: runtime.health().backup.status == 'degraded')
        self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'backup_uncertain')

    def test_configuration_change_latches(self):
        runtime, gate = self.ready()
        old = self.data
        self.data += b' '
        self.assertEqual(self.request('bob')[0], 503)
        self.data = old
        self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'configuration_uncertain')

    def test_visibility_fault_latches(self):
        runtime, gate = self.ready()
        healthy = runtime.health()
        degraded = RuntimeHealth(healthy.configuration, Visibility('degraded', ('event_loss',)),
                                 healthy.backup, healthy.context)
        with patch.object(runtime, 'health', return_value=degraded):
            self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'visibility_uncertain')

    def test_context_fault_latches(self):
        runtime, gate = self.ready()
        healthy = runtime.health()
        degraded = RuntimeHealth(healthy.configuration, healthy.visibility, healthy.backup, 'degraded')
        with patch.object(runtime, 'health', return_value=degraded):
            self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'context_uncertain')

    def test_health_exception_and_stop(self):
        runtime, gate = self.ready()
        with patch.object(runtime, 'health', side_effect=OSError('synthetic')):
            self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'health_unavailable')
        gate.stop_admission()
        self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'stopped')

    def test_stop_healthy_gate(self):
        runtime, gate = self.ready()
        gate.stop_admission()
        self.assertEqual(self.request('bob')[0], 503)
        self.assertEqual(gate.inspect(), 'stopped')

    def test_reject_non_runtime(self):
        with self.assertRaises(ValueError):
            ActiveGate(object())
