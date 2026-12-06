import unittest
from threading import Event
from unittest.mock import patch
from bastion.containment import Scope
from bastion.queued_denials import QueuedDenials
import test_denial_collector as fixture


class QueueHTTPTests(unittest.TestCase):
    per_peer = 64
    global_limit = 64
    request = fixture.DenialHTTPTests.request
    command = fixture.DenialHTTPTests.command

    def setUp(self):
        from bastion.correlation import Correlator
        from bastion.denial_collector import DenialCollector
        from bastion.telemetry import Collector, Telemetry
        key = b'k'*32
        self.correlator = Correlator()
        self.telemetry = Telemetry(self.correlator, {'gate':Collector(key,frozenset({'api'}),frozenset({'access_denied'}))}, audience='lab')
        self.sink = DenialCollector(self.telemetry,key,collector='gate',audience='lab')
        self.denial_collector = QueuedDenials(self.sink,capacity=2,journal=getattr(self,'journal',None))
        self.addCleanup(self.denial_collector.close, 2)
        fixture.fixture.HTTPTests.setUp(self)

    def block_sink(self):
        entered, release = Event(), Event()
        original = self.telemetry.ingest
        def blocked(*args):
            entered.set()
            if not release.wait(5): raise RuntimeError('test timeout')
            return original(*args)
        self.telemetry.ingest = blocked
        self.addCleanup(release.set)
        return entered, release

    def test_http_independent_of_stalled_sink(self):
        entered, release = self.block_sink()
        self.assertEqual(self.command().status,'contained')
        try:
            self.assertEqual(self.request()[0],403)
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.request('bob')[0],200)
            for _ in range(3): self.assertEqual(self.request()[0],403)
            s=self.denial_collector.snapshot()
            self.assertEqual((s['active'],s['pending'],s['dropped']),(1,2,1))
            self.assertFalse(self.denial_collector.close(0))
        finally:
            release.set()
        self.assertTrue(self.denial_collector.close(2))
        self.assertEqual(self.sink.snapshot()['observed'],3)
        self.assertEqual(self.denial_collector.snapshot()['completed'],3)

    def test_closed_queue_does_not_bypass_containment(self):
        self.assertTrue(self.denial_collector.close())
        self.assertEqual(self.command().status,'contained')
        self.assertEqual(self.request()[0],403)
        self.assertEqual(self.denial_collector.snapshot()['dropped'],1)
        self.assertEqual(self.calls,0)

    def test_stale_event_not_refreshed_on_delivery(self):
        with patch('bastion.queued_denials.time',return_value=1):
            self.denial_collector.record(Scope('api','alice'))
        self.assertTrue(self.denial_collector.close())
        self.assertEqual(self.sink.snapshot()['lost'],1)
        self.assertEqual(self.sink.snapshot()['observed'],0)

    def test_worker_exception_visible(self):
        def broken(*args,**kwargs): raise RuntimeError('worker')
        self.sink.record=broken
        self.denial_collector.record(Scope('api','alice'))
        self.assertTrue(self.denial_collector.close())
        s=self.denial_collector.snapshot()
        self.assertEqual((s['completed'],s['worker_errors']),(1,1))

    def test_invalid_limits(self):
        for n in (0,4097,True):
            with self.assertRaises(ValueError): QueuedDenials(self.sink,capacity=n)
        with self.assertRaises(ValueError): self.denial_collector.close(float('nan'))
