"""Bounded TCP decoding and actual local loopback endpoints on Windows."""
import os
import socket
import struct
import sys
import unittest
from ipaddress import ip_address
from bastion.windows_tcp_sensor import _parse_table, tcp_inventory


def port(value):
    return int.from_bytes(value.to_bytes(2,'big'),'little')


def row4(state=5, local='127.0.0.1', lp=12345, remote='192.0.2.1', rp=443, pid=42):
    return struct.pack('<I4sI4sII',state,ip_address(local).packed,port(lp),
                       ip_address(remote).packed,port(rp),pid)


class TcpDecodeTests(unittest.TestCase):
    def test_ipv4_byte_order_and_owner(self):
        result, = _parse_table(struct.pack('<I',1)+row4(),4,1)
        self.assertEqual((result.local_address,result.local_port,result.remote_address,
                          result.remote_port,result.owner_pid,result.state),
                         ('127.0.0.1',12345,'192.0.2.1',443,42,5))

    def test_ipv6_scope_and_byte_order(self):
        row=struct.pack('<16sII16sIIII',ip_address('fe80::1').packed,0x07000000,
            port(23456),ip_address('fe80::2').packed,0x08000000,port(443),5,42)
        result, = _parse_table(struct.pack('<I',1)+row,6,1)
        self.assertEqual((result.family,result.local_address,result.local_scope,
                          result.remote_address,result.remote_scope,result.local_port,
                          result.remote_port,result.owner_pid),
                         (6,'fe80::1',7,'fe80::2',8,23456,443,42))

    def test_listener_ignores_undefined_remote(self):
        result, = _parse_table(struct.pack('<I',1)+row4(state=2),4,1)
        self.assertEqual((result.remote_address,result.remote_port,result.remote_scope),
                         (None,None,0))

    def test_empty_success_and_invalid_tables(self):
        self.assertEqual(_parse_table(bytes(4),4,1),())
        for raw in (b'',struct.pack('<I',2)+row4(),struct.pack('<I',1)+row4()[:-1],
                    struct.pack('<I',1)+row4(state=99),struct.pack('<I',1)+row4()*2):
            with self.subTest(raw_length=len(raw)):
                with self.assertRaises(ValueError):
                    _parse_table(raw,4,1)

    def test_invalid_policy_before_native_call(self):
        for kw in ({'family':True},{'family':0},{'capacity':0},{'capacity':True},
                   {'capacity':16385}):
            with self.assertRaises(ValueError):
                tcp_inventory(**kw)


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeTcpTests(unittest.TestCase):
    def check_loopback(self,family,af,address):
        with socket.socket(af,socket.SOCK_STREAM) as listener:
            listener.settimeout(3)
            listener.bind((address,0))
            listener.listen(1)
            listen_port=listener.getsockname()[1]
            with socket.socket(af,socket.SOCK_STREAM) as client:
                client.settimeout(3)
                client.connect((address,listen_port))
                accepted,_=listener.accept()
                with accepted:
                    client_port=client.getsockname()[1]
                    rows=tcp_inventory(family=family)
                    own=[r for r in rows if r.owner_pid==os.getpid()]
                    self.assertTrue(any(r.state==2 and r.local_address==address
                        and r.local_port==listen_port and r.remote_port is None for r in own))
                    self.assertTrue(any(r.state==5 and r.local_port==client_port
                        and r.remote_address==address and r.remote_port==listen_port for r in own))
                    self.assertTrue(any(r.state==5 and r.local_port==listen_port
                        and r.remote_port==client_port for r in own))
                    print('NATIVE_TCP_IPV%d_LOOPBACK_OWNER=OK'%family,flush=True)

    def test_ipv4_loopback(self):
        self.check_loopback(4,socket.AF_INET,'127.0.0.1')

    def test_ipv6_loopback(self):
        self.check_loopback(6,socket.AF_INET6,'::1')
