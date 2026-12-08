"""Synthetic ambiguity controls and one native child loopback connection."""
import socket
import subprocess
import sys
import unittest
from bastion.process_tcp_association import observe_tcp
from bastion.windows_process_identity import ProcessIdentity, inspect_identity
from bastion.windows_tcp_sensor import TcpEndpoint


class AssociationTests(unittest.TestCase):
    def setUp(self):
        self.identity = ProcessIdentity(42,100)
        self.row = TcpEndpoint(4,'127.0.0.1',1234,'127.0.0.1',4321,5,42)

    def check(self, **kw):
        args = dict(identity_source=lambda pid:self.identity,
                    tcp_source=lambda **kwargs:(self.row,),clock=lambda:1)
        args.update(kw)
        return observe_tcp(self.identity,**args)

    def test_stable_candidate_and_filter(self):
        other = TcpEndpoint(4,'127.0.0.1',1235,'127.0.0.1',4321,5,43)
        old = TcpEndpoint(4,'127.0.0.1',1236,'127.0.0.1',4321,11,42)
        result = self.check(tcp_source=lambda **kw:(self.row,other,old))
        self.assertEqual((result.status,result.identity,result.endpoints,result.observed_at),
                         ('candidate',self.identity,(self.row,),1))

    def test_reused_pid_before_query(self):
        result = self.check(identity_source=lambda pid:ProcessIdentity(pid,101),
                            tcp_source=lambda **kw:self.fail('must not query table'))
        self.assertEqual((result.status,result.endpoints),('identity_uncertain',()))

    def test_reused_pid_after_query(self):
        identities=iter((self.identity,ProcessIdentity(42,101)))
        result=self.check(identity_source=lambda pid:next(identities))
        self.assertEqual((result.status,result.identity,result.endpoints),
                         ('identity_uncertain',None,()))

    def test_unavailable_source_not_empty_success(self):
        def broken(**kw):
            raise OSError('synthetic table error')
        self.assertEqual(self.check(tcp_source=broken).status,'source_unavailable')
        self.assertEqual(self.check(identity_source=lambda pid:None).status,'identity_uncertain')
        self.assertEqual(self.check(tcp_source=lambda **kw:()).status,'candidate')

    def test_timing_uncertainty(self):
        for stamps in ((2,1),(1,4),(1,2,1),(1,2,4)):
            sequence=iter(stamps)
            with self.subTest(stamps=stamps):
                self.assertEqual(self.check(clock=lambda:next(sequence)).status,'timing_uncertain')

    def test_invalid_inventory(self):
        for rows in ([],(self.row,self.row),(None,),
                     (TcpEndpoint(6,'::1',1,'::1',2,5,42),)):
            with self.subTest(rows=rows):
                self.assertEqual(self.check(capacity=1,tcp_source=lambda **kw:rows).status,
                                 'inventory_uncertain')

    def test_invalid_policy(self):
        for kw in ({'family':True},{'capacity':0},{'max_duration':float('nan')},
                   {'identity_source':None}):
            with self.assertRaises(ValueError):
                self.check(**kw)


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeAssociationTests(unittest.TestCase):
    def test_controlled_child_tcp_candidate(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            listener.settimeout(5)
            port=listener.getsockname()[1]
            code=('import socket,sys; '
                  's=socket.create_connection(("127.0.0.1",int(sys.argv[1])),3); '
                  'sys.stdin.buffer.read(1); s.close()')
            with subprocess.Popen([sys.executable,'-I','-c',code,str(port)],
                                  stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as child:
                try:
                    accepted,address=listener.accept()
                    with accepted:
                        identity=inspect_identity(child.pid)
                        result=observe_tcp(identity,max_duration=5)
                        self.assertEqual(result.status,'candidate')
                        self.assertEqual(result.identity,identity)
                        self.assertTrue(any(row.owner_pid==child.pid and row.state==5
                            and row.local_port==address[1] and row.remote_port==port
                            and row.remote_address=='127.0.0.1' for row in result.endpoints))
                        self.assertIsNone(child.poll())
                        print('NATIVE_CHILD_TCP_CANDIDATE=OK',flush=True)
                finally:
                    child.stdin.close()
                    child.wait(timeout=10)
