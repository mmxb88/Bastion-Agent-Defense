import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from bastion.endpoint_journal import RetainedAlert
from bastion.endpoint_review import EndpointReport
from bastion.windows_endpoint_status import _encode,StatusSink,provision
from bastion.windows_endpoint_observer import decode,read_status,Observation,ServiceState
from bastion.windows_endpoint_gui import presentation,Dashboard


def alert(seq):
    return RetainedAlert('limited','urgent_review','urgent_review',seq)


def report(seq):
    return EndpointReport('limited','urgent_review',triage='urgent_review',
                          evidence='retained',evidence_sequence=seq)


class ProjectionTests(unittest.TestCase):
    def test_maximum_suffix_and_roundtrip(self):
        entries=tuple(alert(i) for i in range(101,121))
        raw=_encode(report(120),history=entries)
        self.assertLessEqual(len(raw),4096)
        self.assertEqual(decode(raw).history,entries)

    def test_reject_inconsistent_or_incomplete_history(self):
        for entries in ((alert(2),),(alert(1),alert(3)),(alert(1),alert(1)),()):
            with self.subTest(entries=entries),self.assertRaises(ValueError):
                _encode(report(3),history=entries)

    def test_reject_raw_fields_and_unavailable_history(self):
        data=json.loads(_encode(report(1),history=(alert(1),)))
        data['history'][0]['raw']='private'
        with self.assertRaises(ValueError):
            decode(json.dumps(data).encode('ascii'))
        with self.assertRaises(ValueError):
            _encode(EndpointReport('degraded',evidence='unavailable'),history=(alert(1),))

    def test_distinguish_empty_and_unavailable(self):
        current=EndpointReport('limited',evidence='verified')
        self.assertEqual(decode(_encode(current,history=())).history,())
        self.assertIsNone(decode(_encode(current)).history)
        failed=decode(_encode(EndpointReport('degraded',evidence='unavailable')))
        self.assertEqual(presentation(Observation(ServiceState('stopped'),failed,'historical'))['history_state'],'History unavailable')

    def test_latest_first_presentation(self):
        status=decode(_encode(report(2),history=(alert(1),alert(2))))
        fields=presentation(Observation(ServiceState('running'),status,'recent_unverified'))
        self.assertEqual([row[0] for row in fields['history_rows']],['2','1'])
        self.assertIn('not independently authenticated',fields['history_state'])


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeProjectionTests(unittest.TestCase):
    def test_native_atomic_projection_and_tk_rendering(self):
        from bastion.windows_owner import user_as_default_owner
        import tkinter as tk
        with tempfile.TemporaryDirectory() as tmp,user_as_default_owner():
            root=Path(tmp).resolve()/'reports'
            provision(root)
            sink=StatusSink(root)
            self.assertTrue(sink(report(2),history=(alert(1),alert(2))))
            window=tk.Tk()
            try:
                panel=Dashboard(window,root,source=lambda p:Observation(ServiceState('running'),read_status(p),'recent_unverified'),auto_refresh=False)
                def refresh():
                    panel.refresh()
                    deadline=time.monotonic()+5
                    while panel.busy and time.monotonic()<deadline:
                        window.update()
                        time.sleep(.02)
                    self.assertFalse(panel.busy)
                refresh()
                self.assertEqual(len(panel.history.get_children()),2)
                self.assertEqual(str(panel.history.item(panel.history.get_children()[0],'values')[0]),'2')
                self.assertTrue(sink(EndpointReport('degraded',evidence='unavailable')))
                refresh()
                self.assertEqual(len(panel.history.get_children()),0)
                self.assertEqual(panel.history_state.get(),'History unavailable')
            finally:
                window.destroy()
        print('ENDPOINT_HISTORY_ATOMIC_TK=OK',flush=True)
