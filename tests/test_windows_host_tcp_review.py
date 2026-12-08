import socket
import sys
import unittest
from dataclasses import asdict,replace
from bastion.windows_host_tcp_review import sample,HostTcpReview
from bastion.windows_tcp_sensor import TcpEndpoint,tcp_inventory


def connection(address,pid=42,port=1234,family=4):
    return TcpEndpoint(family,'192.0.2.1' if family==4 else '2001:db8::1',port,
                       address,443,5,pid)


def source(v4=(),v6=()):
    return lambda *,family,capacity: v4 if family==4 else v6


class HostReviewTests(unittest.TestCase):
    def test_empty_snapshot(self):
        self.assertEqual(sample(source=source()),HostTcpReview('observed'))

    def test_groups_without_identity_or_address_export(self):
        v4=(connection('192.0.2.2'),connection('192.0.2.3',port=1235),
            connection('192.0.2.3',port=1236),connection('127.0.0.1',port=1237))
        v6=(connection('2001:db8::2',family=6),connection('::ffff:c000:203',family=6,port=1235))
        result=sample(source=source(v4,v6),peer_threshold=3)
        self.assertEqual(result,HostTcpReview('review',4,2,0,1))
        self.assertEqual(set(asdict(result)),{'status','ipv4_established','ipv6_established','listeners','peer_groups_review'})
        self.assertNotIn('192.0.2',repr(result))

    def test_distinct_groups_not_combined(self):
        v4=(connection('192.0.2.2',pid=42),connection('192.0.2.3',pid=43))
        self.assertEqual(sample(source=source(v4),peer_threshold=2).status,'observed')

    def test_missing_family_never_partial_success(self):
        def broken(*,family,capacity):
            if family==6:
                raise OSError('fixture')
            return (connection('192.0.2.2'),)
        self.assertEqual(sample(source=broken),HostTcpReview('inventory_unavailable'))

    def test_bad_inventory_refused(self):
        row=connection('192.0.2.2')
        for rows in ((row,row),(replace(row,owner_pid=True),),(replace(row,remote_port=0),),
                     (replace(row,family=6),),(replace(row,remote_address='not an address'),)):
            self.assertEqual(sample(source=source(rows)).status,'inventory_unavailable')

    def test_clock_discontinuity(self):
        ticks=iter((1.,1.1,1.2,1.15))
        self.assertEqual(sample(source=source(),clock=lambda:next(ticks)).status,'timing_uncertain')

    def test_duration_limit(self):
        ticks=iter((1.,4.))
        self.assertEqual(sample(source=source(),clock=lambda:next(ticks)).status,'timing_uncertain')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeHostReviewTests(unittest.TestCase):
    def test_real_dual_stack_established_and_listening(self):
        import os
        from contextlib import ExitStack
        with ExitStack() as stack:
            ports={}
            for family,address,af in ((4,'127.0.0.1',socket.AF_INET),(6,'::1',socket.AF_INET6)):
                listener=stack.enter_context(socket.socket(af,socket.SOCK_STREAM))
                listener.bind((address,0))
                listener.listen(1)
                listener.settimeout(3)
                client=stack.enter_context(socket.socket(af,socket.SOCK_STREAM))
                client.settimeout(3)
                client.connect(listener.getsockname())
                accepted,_=listener.accept()
                stack.enter_context(accepted)
                ports[family]=listener.getsockname()[1]
            def native(*,family,capacity):
                rows=tcp_inventory(family=family,capacity=capacity)
                self.assertTrue(any(r.owner_pid==os.getpid() and r.local_port==ports[family] and r.state==2 for r in rows))
                self.assertTrue(any(r.owner_pid==os.getpid() and r.local_port==ports[family] and r.state==5 for r in rows))
                return rows
            result=sample(source=native)
            self.assertIn(result.status,('observed','review'))
            self.assertGreaterEqual(result.ipv4_established,2)
            self.assertGreaterEqual(result.ipv6_established,2)
            self.assertGreaterEqual(result.listeners,2)
        print('ENDPOINT_HOST_TCP_DUAL_STACK=OK',flush=True)
