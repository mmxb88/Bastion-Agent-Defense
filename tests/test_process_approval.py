"""Operator approval gate, with native identity proof but no OS enforcement."""
import os
import subprocess
import sys
import unittest
from dataclasses import replace
from bastion.admin import Command, Credential, authenticate
from bastion.containment import Scope
from bastion.process_approval import ProcessApproval
from bastion.windows_process_identity import ProcessIdentity, inspect_identity

KEY=b'k'*32
KEYS={'operator':Credential(KEY,frozenset({'lab'}),frozenset({'approve','revoke'}))}


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.now=100
        self.identity=ProcessIdentity(0xF0000000,123)
        self.actual=self.identity
        self.gate=ProcessApproval('lab',self.identity,KEYS,clock=lambda:self.now,
            wall_clock=lambda:self.now,identity_source=lambda pid:self.actual)
        self.cmd=Command('operator',self.gate.audience,'one','approve',self.gate.scope,100,110,5)

    def send(self,cmd=None,tag=None):
        cmd=cmd or self.cmd
        return self.gate.execute(cmd,authenticate(cmd,KEY) if tag is None else tag)

    def test_signed_exact_scope_and_expiry(self):
        self.assertEqual(self.gate.check().status,'clear')
        result=self.send()
        self.assertEqual(result.status,'eligible')
        self.assertEqual(self.gate.check().revision,result.revision)
        self.now=105
        self.assertEqual(self.gate.check().status,'clear')
        self.assertEqual(self.send().status,'replay')

    def test_forgery_and_scope_tampering(self):
        self.assertEqual(self.send(tag=b'x'*32).status,'unauthorized')
        self.assertEqual(self.send(replace(self.cmd,scope=Scope('lab','other'))).status,'unauthorized')
        self.assertEqual(self.send(replace(self.cmd,value=6),authenticate(self.cmd,KEY)).status,'unauthorized')
        self.assertEqual(self.gate.check().status,'clear')

    def test_session_replay_refused(self):
        other=ProcessApproval('lab',self.identity,KEYS,identity_source=lambda pid:self.identity,
                              clock=lambda:self.now,wall_clock=lambda:self.now)
        self.assertNotEqual(other.audience,self.gate.audience)
        self.assertEqual(other.execute(self.cmd,authenticate(self.cmd,KEY)).status,'unauthorized')

    def test_identity_change_latches(self):
        self.assertEqual(self.send().status,'eligible')
        self.actual=ProcessIdentity(self.identity.pid,124)
        self.assertEqual(self.gate.check().status,'identity_uncertain')
        self.actual=self.identity
        self.assertEqual(self.gate.check().status,'identity_uncertain')
        self.assertEqual(self.send(replace(self.cmd,nonce='two')).status,'identity_uncertain')

    def test_revocation_exact_revision(self):
        result=self.send()
        revoke=replace(self.cmd,nonce='two',operation='revoke',value=result.revision+1)
        self.assertEqual(self.send(revoke).status,'not_current')
        self.assertEqual(self.send(replace(revoke,nonce='three',value=result.revision)).status,'revoked')
        self.assertEqual(self.gate.check().status,'clear')

    def test_protected_processes(self):
        for pid in {4,os.getpid(),os.getppid(),42}-{0}:
            with self.assertRaises(ValueError):
                ProcessApproval('lab',ProcessIdentity(pid,123),KEYS,protected_pids=(42,))

    def test_closed_and_no_public_scope_mutation(self):
        with self.assertRaises(AttributeError):
            self.gate.scope=Scope('lab','other')
        self.gate.close()
        self.assertEqual(self.send().status,'unavailable')
        self.assertEqual(self.gate.check().status,'identity_uncertain')

    def test_invalid_ttl(self):
        self.assertEqual(self.send(replace(self.cmd,value=31)).status,'invalid')
        self.assertEqual(self.gate.check().status,'clear')


    def test_clock_rollback_latches_approval_session(self):
        self.assertEqual(self.send().status,'eligible')
        self.now=99
        self.assertEqual(self.gate.check().status,'unavailable')
        self.now=106
        self.assertEqual(self.gate.check().status,'unavailable')
        self.assertEqual(self.send(replace(self.cmd,nonce='fresh')).status,'unavailable')

    def test_clock_exception_latches_approval_session(self):
        from unittest.mock import patch
        self.assertEqual(self.send().status,'eligible')
        with patch.object(self.gate._backend,'_clock',side_effect=OSError('clock unavailable')):
            self.assertEqual(self.gate.check().status,'unavailable')
        self.assertEqual(self.gate.check().status,'unavailable')

    def test_authorization_clock_failure_latches_without_approval(self):
        from unittest.mock import patch
        with patch.object(self.gate._admin,'_clock',side_effect=OSError('clock unavailable')):
            self.assertEqual(self.send().status,'unavailable')
        self.assertEqual(self.send(replace(self.cmd,nonce='fresh')).status,'unavailable')
        self.assertEqual(self.gate.check().status,'unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeApprovalTests(unittest.TestCase):
    def test_real_child_approval_does_not_act(self):
        with subprocess.Popen([sys.executable,'-I','-c','import sys; sys.stdin.buffer.read(1)'],
                              stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                gate=ProcessApproval('lab',inspect_identity(child.pid),KEYS,wall_clock=lambda:100)
                cmd=Command('operator',gate.audience,'one','approve',gate.scope,100,110,5)
                self.assertEqual(gate.execute(cmd,authenticate(cmd,KEY)).status,'eligible')
                self.assertEqual(gate.check().status,'eligible')
                self.assertIsNone(child.poll())
                gate.close()
                self.assertEqual(gate.check().status,'identity_uncertain')
                self.assertIsNone(child.poll())
                print('NATIVE_PROCESS_APPROVAL_NO_OS_EFFECT=OK',flush=True)
            finally:
                child.stdin.close()
                child.wait(timeout=10)
