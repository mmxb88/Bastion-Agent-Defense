import gc
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from bastion.local_service import initialize, running
from bastion.local_gui import Dashboard,execute

PASSWORD=b'synthetic-v72-long-passphrase'

@unittest.skipUnless(sys.platform=='linux','Linux local UI')
class DashboardTests(unittest.TestCase):
    def setUp(self):
        import tkinter as tk
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'state'
        initialize(self.root,password=PASSWORD)
        self.window=tk.Tk()
        self.addCleanup(self._destroy_dashboard)
        self.ui=Dashboard(self.window,self.root)
        self.ui.ask=lambda:PASSWORD.decode()
        self.ui.confirm=lambda _:True
        self.window.update()

    def _destroy_dashboard(self):
        # Tcl/Tk objects must be released on their creating thread. The test
        # callbacks can capture this TestCase, leaving a reference cycle that
        # a subsequent runtime worker would otherwise collect.
        ui=getattr(self,'ui',None)
        window=self.window
        self.ui=None
        self.window=None
        if ui is not None:
            ui.ask=None
            ui.confirm=None
        try:
            window.destroy()
        finally:
            del ui,window
            gc.collect()

    def click(self,op):
        self.ui.buttons[op].invoke()
        self.window.update()
        return self.ui.report.get()

    def test_real_widget_verify_and_status(self):
        self.assertTrue(json.loads(self.click('verify'))['verified'])
        self.ui.actor.set('contained')
        self.assertEqual(json.loads(self.click('status'))['status'],'contained')

    def test_real_widget_release_then_contain(self):
        self.ui.actor.set('contained')
        rev=json.loads(self.click('status'))['revision']
        self.ui.value.set(str(rev))
        self.assertEqual(json.loads(self.click('release'))['status'],'revoked')
        self.ui.value.set('300')
        self.assertEqual(json.loads(self.click('contain'))['status'],'contained')

    def test_token_mutation_and_secret_redaction(self):
        self.ui.actor.set('allowed')
        self.assertFalse(json.loads(self.click('token-revoke'))['active'])
        self.assertTrue(json.loads(self.click('token-renew'))['active'])
        self.assertNotIn(PASSWORD.decode(),self.ui.report.get())
        self.assertNotIn('token-show',self.ui.buttons)

    def test_no_actor_no_password_prompt(self):
        self.ui.ask=lambda:self.fail('unexpected prompt')
        self.assertIn('Select an actor',self.click('contain'))

    def test_cancel_no_effect(self):
        self.ui.actor.set('allowed')
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.ui.confirm=lambda _:False
        self.ui.ask=lambda:self.fail('unexpected prompt')
        self.assertIn('Cancelled',self.click('token-revoke'))
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_wrong_password_redacted(self):
        self.ui.ask=lambda:'wrong-synthetic-passphrase'
        self.assertIn('Refused or uncertain',self.click('verify'))
        self.assertNotIn('wrong-synthetic-passphrase',self.ui.report.get())

    def test_locked_service_refused(self):
        with running(self.root,password=PASSWORD):
            self.ui.actor.set('allowed')
            self.assertIn('Refused or uncertain',self.click('token-revoke'))

    def test_invalid_revision_and_no_token_export(self):
        for op,actor,value in [('release','contained','0'),('contain','contained','301'),('token-show','allowed','')]:
            with self.assertRaises(ValueError):
                execute(self.root,PASSWORD,op,actor,value)

    def test_external_witness_required(self):
        other=self.root.parent/'external-state'
        folder=self.root.parent/'separate'
        folder.mkdir(mode=0o700)
        ext=folder/'witness'
        initialize(other,password=PASSWORD,external_witness=ext)
        with self.assertRaises(ValueError): execute(other,PASSWORD,'verify')
        self.assertTrue(execute(other,PASSWORD,'verify',external_witness=ext)['verified'])
