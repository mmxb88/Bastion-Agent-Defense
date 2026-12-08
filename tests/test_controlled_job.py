"""Native signed job restriction integration; fixed owned benign worker only."""
import sys
import unittest
from dataclasses import replace
from bastion.admin import Command,Credential,authenticate
from bastion.controlled_job import controlled_job_lab

KEY=b'k'*32
KEYS={'operator':Credential(KEY,frozenset({'lab'}),frozenset({'approve','revoke'}))}


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeControlledJobTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.context=controlled_job_lab('lab',KEYS,clock=lambda:self.now,
                                        wall_clock=lambda:self.now)
        self.session=self.context.__enter__()
        self.addCleanup(self.context.__exit__,None,None,None)
        self.cmd=Command('operator',self.session.audience,'one','approve',
                         self.session.scope,100,110,5)

    def send(self,cmd=None,tag=None):
        cmd=cmd or self.cmd
        return self.session.execute(cmd,authenticate(cmd,KEY) if tag is None else tag)

    def test_native_signed_restriction_and_expiry(self):
        self.assertEqual(self.session.probe(),'allowed')
        result=self.send()
        self.assertEqual(result.status,'restricted')
        self.assertEqual(self.session.probe(),'denied')
        self.now=105
        self.assertEqual(self.session.poll().status,'clear')
        self.assertEqual(self.session.probe(),'allowed')
        self.assertEqual(self.send().status,'replay')
        print('NATIVE_SIGNED_JOB_EXPIRY=OK',flush=True)

    def test_native_signed_revocation(self):
        result=self.send()
        self.assertEqual(result.status,'restricted')
        self.assertEqual(self.session.probe(),'denied')
        revoke=replace(self.cmd,nonce='two',operation='revoke',value=result.revision+1)
        self.assertEqual(self.send(revoke).status,'not_current')
        self.assertEqual(self.session.probe(),'denied')
        self.assertEqual(self.send(replace(revoke,nonce='three',value=result.revision)).status,'revoked')
        self.assertEqual(self.session.probe(),'allowed')
        print('NATIVE_SIGNED_JOB_REVOCATION=OK',flush=True)

    def test_forgery_cannot_change_native_job(self):
        self.assertEqual(self.send(tag=b'x'*32).status,'unauthorized')
        self.assertEqual(self.session.probe(),'allowed')
        self.assertEqual(self.send().status,'restricted')
        revoke=replace(self.cmd,nonce='two',operation='revoke',value=1)
        self.assertEqual(self.send(revoke,b'x'*32).status,'unauthorized')
        self.assertEqual(self.session.probe(),'denied')

    def test_rollback_latches_native_session(self):
        self.assertEqual(self.send().status,'restricted')
        self.now=99
        self.assertEqual(self.session.poll().status,'unavailable')
        self.now=106
        self.assertEqual(self.session.probe(),'unavailable')
        self.assertEqual(self.send().status,'unavailable')
