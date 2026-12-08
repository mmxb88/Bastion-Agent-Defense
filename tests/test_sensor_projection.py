import json
import sys
import unittest
import time
from bastion.endpoint_review import EndpointReport
from bastion.windows_host_tcp_review import HostTcpReview
from bastion.file_integrity_review import FileIntegrityReview
from bastion.persistence_review import PersistenceSummary
from bastion.windows_persistence_review import PersistenceReview
from bastion.windows_service_review import ServiceReview
from bastion.windows_task_review import TaskReview
from bastion.windows_endpoint_status import _encode
from bastion.windows_endpoint_observer import decode,Observation,ServiceState
from bastion.windows_endpoint_gui import presentation,Dashboard


def report():
    return EndpointReport('limited',evidence='verified',host_tcp=HostTcpReview('observed',3,4,2),
        integrity=FileIntegrityReview('matched'),persistence=PersistenceSummary('limited',
        PersistenceReview('baseline',2),ServiceReview('observed',3),TaskReview('cached',4)))


class SensorProjectionTests(unittest.TestCase):
    def test_redacted_roundtrip(self):
        raw=_encode(report(),history=())
        data=json.loads(raw)
        self.assertEqual(data['schema'],3)
        self.assertEqual(len(data['sensors']),8)
        self.assertEqual(data['sensors']['tasks'],'cached')
        self.assertEqual(data['sensors']['integrity'],'matched')
        self.assertEqual(decode(raw).history,())
        self.assertEqual(dict(decode(raw).sensors),data['sensors'])

    def test_reject_extra_missing_or_raw_sensor_fields(self):
        for key,value in [('raw','private'),('tasks','private'),('tasks',42)]:
            data=json.loads(_encode(report()))
            data['sensors'][key]=value
            with self.assertRaises(ValueError):
                decode(json.dumps(data).encode('ascii'))
        data=json.loads(_encode(report()))
        del data['sensors']['tasks']
        with self.assertRaises(ValueError):
            decode(json.dumps(data).encode('ascii'))

    def test_legacy_status_not_reported(self):
        old=decode(_encode(EndpointReport('limited',evidence='verified')))
        self.assertIsNone(old.sensors)
        self.assertEqual(presentation(Observation(ServiceState('running'),old,'recent_unverified'))['sensor_states'],{})

    def test_no_history_available_is_distinct(self):
        result=decode(_encode(EndpointReport('degraded',evidence='unavailable',integrity=FileIntegrityReview('changed'))))
        self.assertIsNone(result.history)
        self.assertEqual(dict(result.sensors)['integrity'],'changed')


@unittest.skipUnless(sys.platform=='win32','native Tk required')
class NativeSensorProjectionTests(unittest.TestCase):
    def test_native_dashboard_sensor_states(self):
        import tkinter as tk
        window=tk.Tk()
        current=[decode(_encode(report(),history=()))]
        try:
            panel=Dashboard(window,None,source=lambda p:Observation(ServiceState('running'),current[0],'recent_unverified'),auto_refresh=False)
            def refresh():
                panel.refresh()
                deadline=time.monotonic()+4
                while panel.busy and time.monotonic()<deadline:
                    window.update()
                    time.sleep(.02)
                self.assertFalse(panel.busy)
            refresh()
            self.assertEqual(panel.sensor_values['tasks'].get(),'Cached')
            self.assertEqual(panel.sensor_values['integrity'].get(),'Matched')
            current[0]=None
            refresh()
            self.assertEqual(panel.sensor_values['integrity'].get(),'Not Reported')
        finally:
            window.destroy()
        print('ENDPOINT_SENSOR_DASHBOARD=OK',flush=True)
