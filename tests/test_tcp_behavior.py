"""Synthetic endpoint changes and a controlled native listener."""
import os
import socket
import sys
import unittest
from time import monotonic, perf_counter, sleep
from bastion.process_tcp_association import Association, observe_tcp
from bastion.windows_process_identity import ProcessIdentity, inspect_identity
from bastion.windows_tcp_sensor import TcpEndpoint
from bastion.tcp_behavior import TcpBehavior


class TcpBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.identity=ProcessIdentity(42,100)
        self.now=10
        self.engine=TcpBehavior(self.identity,capacity=4,peer_threshold=2,
                               max_gap=5,clock=lambda:self.now)

    def row(self,remote='192.0.2.1',port=1234):
        return TcpEndpoint(4,'127.0.0.1',port,remote,443,5,42)

    def feed(self,*rows):
        return self.engine.consume(Association('candidate',self.identity,rows,self.now))

    def test_baseline_and_peer_diversity(self):
        first=self.feed(self.row())
        self.assertEqual((first.status,first.distinct_peers,first.new_peers),('baseline',1,0))
        self.now+=1
        a=self.feed(self.row(),self.row('192.0.2.2',1235),self.row(port=1236))
        self.assertEqual((a.status,a.established,a.distinct_peers,a.new_peers),('review',3,2,1))
        self.assertEqual(a.signals,('peer_diversity',))

    def test_listener_delta_not_repeated_alert(self):
        self.feed()
        self.now+=1
        listener=TcpEndpoint(4,'127.0.0.1',1234,None,None,2,42)
        self.assertEqual(self.feed(listener).signals,('new_listener_observed',))
        self.now+=1
        self.assertEqual(self.feed(listener).signals,())

    def test_initial_listener_is_baseline(self):
        listener=TcpEndpoint(4,'127.0.0.1',1234,None,None,2,42)
        self.assertEqual(self.feed(listener).status,'baseline')

    def test_uncertainty_latches(self):
        self.feed(self.row())
        self.now+=1
        self.assertEqual(self.engine.consume(Association('identity_uncertain')).status,
                         'visibility_uncertain')
        self.assertEqual(self.feed().status,'visibility_uncertain')

    def test_timing_and_duplicate_report(self):
        self.feed()
        self.assertEqual(self.feed().status,'timing_uncertain')
        for stamp in (4,11,None,float('nan')):
            engine=TcpBehavior(self.identity,clock=lambda:10,max_gap=5)
            self.assertEqual(engine.consume(Association('candidate',self.identity,(),stamp)).status,
                             'timing_uncertain')

    def test_invalid_endpoint_and_capacity(self):
        bad=(self.row('invalid'),self.row(port=0),
             TcpEndpoint(4,'127.0.0.1',1,None,None,2,43),
             TcpEndpoint(4,'127.0.0.1',1,'192.0.2.1',443,2,42))
        for rows in [(r,) for r in bad]+[(self.row(),self.row()),tuple(self.row(port=p) for p in range(1,6))]:
            engine=TcpBehavior(self.identity,capacity=4,peer_threshold=2,clock=lambda:10)
            self.assertEqual(engine.consume(Association('candidate',self.identity,rows,10)).status,
                             'inventory_uncertain')

    def test_instance_mismatch(self):
        self.assertEqual(self.engine.consume(Association('candidate',ProcessIdentity(42,101),(),10)).status,
                         'visibility_uncertain')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeTcpBehaviorTests(unittest.TestCase):
    def test_native_loopback_new_listener(self):
        identity=inspect_identity(os.getpid())
        engine=TcpBehavior(identity,max_gap=10)
        baseline=observe_tcp(identity,max_duration=5)
        self.assertEqual(baseline.status,'candidate')
        first=engine.consume(baseline)
        self.assertIn(first.status,('baseline','review'))
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            port=listener.getsockname()[1]
            # Windows monotonic() can have a coarser resolution than the
            # two native table calls. Wait for a distinct real clock tick;
            # do not fabricate timestamps or weaken duplicate rejection.
            deadline=perf_counter()+1
            while monotonic()<=baseline.observed_at and perf_counter()<deadline:
                sleep(.005)
            self.assertGreater(monotonic(),baseline.observed_at,'clock did not advance')
            observation=observe_tcp(identity,max_duration=5)
            self.assertEqual(observation.status,'candidate')
            print('NATIVE_TCP_OBSERVATION_DELTA_SECONDS=',
                  observation.observed_at-baseline.observed_at,flush=True)
            self.assertGreater(observation.observed_at,baseline.observed_at)
            self.assertTrue(any(r.local_port==port and r.state==2 for r in observation.endpoints))
            result=engine.consume(observation)
            self.assertEqual(result.status,'review')
            self.assertIn('new_listener_observed',result.signals)
            self.assertGreaterEqual(result.new_listeners,1)
        print('NATIVE_TCP_BEHAVIOR_LISTENER=OK',flush=True)
