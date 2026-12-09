"""Actual local TCP admission controls; no external network or firewall."""
import socket
import unittest
from dataclasses import replace
from bastion.admin import Command,Credential,authenticate
from bastion.containment import Scope
from bastion.managed_tcp import ManagedTcp

KEY=b'k'*32
KEYS={'operator':Credential(KEY,frozenset({'lab'}),frozenset({'approve','revoke'}))}


class ManagedTcpTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(('127.0.0.1',0))
        self.listener.listen(4)
        self.listener.settimeout(.2)
        self.port=self.listener.getsockname()[1]
        self.gate=ManagedTcp('lab',self.port,KEYS,clock=lambda:self.now,wall_clock=lambda:self.now)
        self.addCleanup(self.gate.close)
        self.cmd=Command('operator',self.gate.audience,'one','approve',self.gate.scope,100,110,5)

    def send(self,cmd=None,tag=None):
        cmd=cmd or self.cmd
        return self.gate.execute(cmd,authenticate(cmd,KEY) if tag is None else tag)

    def assert_connected(self):
        result=self.gate.connect()
        self.assertEqual(result.status,'connected')
        with result.connection as client:
            accepted,_=self.listener.accept()
            with accepted:
                accepted.settimeout(1)
                client.sendall(b'lab')
                self.assertEqual(accepted.recv(3),b'lab')

    def assert_no_connection(self,status):
        result=self.gate.connect()
        self.assertEqual((result.status,result.connection),(status,None))
        with self.assertRaises(socket.timeout):
            self.listener.accept()

    def test_actual_block_and_expiry(self):
        self.assert_connected()
        self.assertEqual(self.send().status,'contained')
        self.assert_no_connection('denied')
        self.now=105
        self.assert_connected()
        self.assertEqual(self.send().status,'replay')
        print('MANAGED_TCP_BLOCK_EXPIRY=OK',flush=True)

    def test_actual_block_and_signed_release(self):
        result=self.send()
        self.assertEqual(result.status,'contained')
        self.assert_no_connection('denied')
        revoke=replace(self.cmd,operation='revoke',nonce='two',value=result.revision)
        self.assertEqual(self.send(replace(revoke,value=result.revision+1)).status,'not_current')
        self.assertEqual(self.send(replace(revoke,nonce='three')).status,'revoked')
        self.assert_connected()
        print('MANAGED_TCP_SIGNED_RELEASE=OK',flush=True)

    def test_invalid_commands_cannot_block(self):
        self.assertEqual(self.send(tag=b'x'*32).status,'unauthorized')
        self.assertEqual(self.send(replace(self.cmd,scope=Scope('lab','other'))).status,'unauthorized')
        self.assertEqual(self.send(replace(self.cmd,value=31)).status,'invalid')
        self.assert_connected()

    def test_session_isolation(self):
        other=ManagedTcp('lab',self.port,KEYS,clock=lambda:self.now,wall_clock=lambda:self.now)
        self.addCleanup(other.close)
        self.assertEqual(other.execute(self.cmd,authenticate(self.cmd,KEY)).status,'unauthorized')

    def test_rollback_latches_and_no_connection(self):
        self.assert_connected()
        self.now=99
        self.assert_no_connection('unavailable')
        self.now=101
        self.assert_no_connection('unavailable')

    def test_close_does_not_interrupt_existing_socket(self):
        result=self.gate.connect()
        self.assertEqual(result.status,'connected')
        with result.connection as client:
            accepted,_=self.listener.accept()
            with accepted:
                accepted.settimeout(1)
                self.gate.close()
                self.assert_no_connection('unavailable')
                client.sendall(b'x')
                self.assertEqual(accepted.recv(1),b'x')

    def test_other_local_socket_unaffected(self):
        self.assertEqual(self.send().status,'contained')
        self.assert_no_connection('denied')
        # Explicit negative control: a direct socket is outside the connector.
        with socket.create_connection(('127.0.0.1',self.port),1) as client:
            accepted,_=self.listener.accept()
            accepted.close()

    def test_invalid_policy(self):
        for port in (True,0,65536):
            with self.assertRaises(ValueError):
                ManagedTcp('lab',port,KEYS)


    def test_unexpected_socket_failure_closes_and_latches(self):
        from unittest.mock import patch
        from bastion.managed_tcp import ConnectionResult
        class FixtureSocket:
            closed=False
            def settimeout(self,timeout):
                raise RuntimeError('fixture failure')
            def close(self):
                self.closed=True
        fixture=FixtureSocket()
        with patch('bastion.managed_tcp.socket.socket',return_value=fixture):
            self.assertEqual(self.gate.connect(),ConnectionResult('unavailable'))
        self.assertTrue(fixture.closed)
        self.assertEqual(self.gate.poll().status,'unavailable')
        self.assert_no_connection('unavailable')


    def test_opt_in_disconnect_only_connector_owned_connections(self):
        self.gate=ManagedTcp('lab',self.port,KEYS,clock=lambda:self.now,
            wall_clock=lambda:self.now,disconnect_on_containment=True)
        self.addCleanup(self.gate.close)
        self.cmd=Command('operator',self.gate.audience,'one','approve',self.gate.scope,100,110,5)
        managed=self.gate.connect()
        self.assertEqual(managed.status,'connected')
        self.addCleanup(managed.connection.close)
        peer,_=self.listener.accept()
        self.addCleanup(peer.close)
        peer.settimeout(1)
        direct=socket.create_connection(('127.0.0.1',self.port),1)
        self.addCleanup(direct.close)
        other,_=self.listener.accept()
        self.addCleanup(other.close)
        other.settimeout(1)
        self.assertEqual(self.send(tag=b'x'*32).status,'unauthorized')
        managed.connection.sendall(b'a')
        self.assertEqual(peer.recv(1),b'a')
        self.assertEqual(self.send().status,'contained')
        self.assertEqual(managed.connection.fileno(),-1)
        self.assertEqual(peer.recv(1),b'')
        direct.sendall(b'b')
        self.assertEqual(other.recv(1),b'b')
        self.assert_no_connection('denied')
        self.now=105
        self.assert_connected()

    def test_opt_in_close_disposes_owned_socket(self):
        gate=ManagedTcp('lab',self.port,KEYS,disconnect_on_containment=True)
        self.addCleanup(gate.close)
        client=gate.connect().connection
        self.addCleanup(client.close)
        peer,_=self.listener.accept()
        self.addCleanup(peer.close)
        peer.settimeout(1)
        gate.close()
        self.assertEqual(client.fileno(),-1)
        self.assertEqual(peer.recv(1),b'')

    def test_post_connect_clock_fault_closes_socket(self):
        from unittest.mock import patch
        from bastion.containment import Result
        with patch.object(self.gate._backend,'check',side_effect=[Result('clear'),Result('unavailable')]):
            result=self.gate.connect()
        self.assertEqual((result.status,result.connection),('unavailable',None))
        peer,_=self.listener.accept()
        with peer:
            peer.settimeout(1)
            self.assertEqual(peer.recv(1),b'')
        self.assertEqual(self.gate.poll().status,'unavailable')

    def test_disconnect_policy_rejects_non_boolean(self):
        with self.assertRaises(ValueError):
            ManagedTcp('lab',self.port,KEYS,disconnect_on_containment=1)
