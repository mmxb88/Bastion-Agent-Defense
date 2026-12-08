"""Native coordinated defense against benign, owned laboratory operations."""
import socket
import sys
import unittest
from dataclasses import replace
from bastion.admin import Command,Credential,authenticate
from bastion.controlled_endpoint import controlled_endpoint_lab

KEY=b'k'*32
KEYS={'operator':Credential(KEY,frozenset({'lab'}),frozenset({'approve','revoke'}))}


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeControlledEndpointTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(('127.0.0.1',0))
        self.listener.listen(4)
        self.listener.settimeout(.2)
        ctx=controlled_endpoint_lab('lab',self.listener.getsockname()[1],KEYS,
            clock=lambda:self.now,wall_clock=lambda:self.now,monitor_interval=None)
        self.session=ctx.__enter__()
        self.addCleanup(ctx.__exit__,None,None,None)
        self.proc=Command('operator',self.session.process_audience,'p','approve',
                          self.session.process_scope,100,120,5)
        self.tcp=Command('operator',self.session.tcp_audience,'t','approve',
                         self.session.tcp_scope,100,120,5)

    def send(self,cmd,tag=None):
        return self.session.execute(cmd,authenticate(cmd,KEY) if tag is None else tag)

    def connected(self):
        result=self.session.connect()
        self.assertEqual(result.status,'connected')
        with result.connection:
            accepted,_=self.listener.accept()
            accepted.close()

    def denied(self,status='denied'):
        result=self.session.connect()
        self.assertEqual((result.status,result.connection),(status,None))
        self.assertEqual(self.session.probe(),status)
        with self.assertRaises(socket.timeout):
            self.listener.accept()

    def test_both_controls_and_expiry(self):
        self.assertEqual(self.session.status(),'clear')
        self.connected()
        self.assertEqual(self.session.probe(),'allowed')
        self.assertEqual(self.send(self.proc).status,'restricted')
        self.assertEqual(self.session.status(),'partial')
        self.denied()
        self.assertEqual(self.send(self.tcp).status,'contained')
        self.assertEqual(self.session.status(),'restricted')
        self.denied()
        self.now=105
        self.assertEqual(self.session.status(),'clear')
        self.connected()
        self.assertEqual(self.session.probe(),'allowed')
        print('COORDINATED_ENDPOINT_EXPIRY=OK',flush=True)

    def test_network_first_and_staggered_expiry(self):
        self.assertEqual(self.send(self.tcp).status,'contained')
        self.assertEqual(self.session.status(),'partial')
        self.denied()
        self.now=101
        self.assertEqual(self.send(self.proc).status,'restricted')
        self.now=105
        self.assertEqual(self.session.status(),'partial')
        self.denied()
        self.now=106
        self.assertEqual(self.session.status(),'clear')
        self.connected()

    def test_forgery_and_cross_audience_do_not_release(self):
        p=self.send(self.proc)
        t=self.send(self.tcp)
        revoke=replace(self.tcp,nonce='r',operation='revoke',value=t.revision)
        self.assertEqual(self.send(revoke,b'x'*32).status,'unauthorized')
        self.assertEqual(self.send(replace(revoke,audience=self.proc.audience)).status,'unauthorized')
        self.assertEqual(self.session.status(),'restricted')
        self.assertEqual(self.send(revoke).status,'revoked')
        self.assertEqual(self.session.status(),'partial')
        self.denied()
        self.assertEqual(self.send(replace(self.proc,nonce='r2',operation='revoke',
                                          value=p.revision)).status,'revoked')
        self.assertEqual(self.session.status(),'clear')

    def test_uncertainty_latches_facade(self):
        self.assertEqual(self.send(self.proc).status,'restricted')
        self.now=99
        self.assertEqual(self.session.status(),'unavailable')
        self.now=106
        self.denied('unavailable')
        self.assertEqual(self.send(self.tcp).status,'unavailable')
        print('COORDINATED_ENDPOINT_FAULT=OK',flush=True)

    def test_tcp_failure_latches_facade(self):
        self.session._tcp.close()
        self.assertEqual(self.session.status(),'unavailable')
        self.denied('unavailable')


    def test_probe_exception_latches_facade(self):
        def broken():
            raise RuntimeError('fixture probe exception')
        self.session._job.probe=broken
        self.assertEqual(self.session.probe(),'unavailable')
        self.denied('unavailable')

    def test_inconsistent_probe_latches_facade(self):
        self.session._job.probe=lambda:'denied'
        self.assertEqual(self.session.probe(),'unavailable')
        self.denied('unavailable')

    def test_connection_closed_on_postcheck_failure(self):
        original=self.session._tcp.connect
        captured=[]
        def connect():
            result=original()
            self.assertEqual(result.status,'connected')
            captured.append(result.connection)
            self.session._job._fault=True
            return result
        self.session._tcp.connect=connect
        result=self.session.connect()
        self.assertEqual((result.status,result.connection),('unavailable',None))
        self.assertEqual(captured[0].fileno(),-1)
        accepted,_=self.listener.accept()
        with accepted:
            accepted.settimeout(1)
            self.assertEqual(accepted.recv(1),b'')
        self.denied('unavailable')
        print('COORDINATED_POSTCHECK_CLOSE=OK',flush=True)

    def test_connect_exception_latches_facade(self):
        def broken():
            raise RuntimeError('fixture connector exception')
        self.session._tcp.connect=broken
        self.denied('unavailable')
        self.assertEqual(self.session.status(),'unavailable')
