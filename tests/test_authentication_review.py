import unittest
from datetime import datetime,timezone
from bastion.authentication_review import AuthenticationMonitor
from bastion.windows_security_log import AuthenticationEvent,SecuritySnapshot


class AuthenticationReviewTests(unittest.TestCase):
    def setUp(self):
        self.now=1000
        self.snapshot=SecuritySnapshot('ok')
        self.monitor=AuthenticationMonitor(limit=3,window=60,threshold=2,
            clock=lambda:self.now,source=lambda **kw:self.snapshot)

    def event(self,n,code=4625,stamp=990):
        return AuthenticationEvent(n,code,datetime.fromtimestamp(stamp,timezone.utc)
                                   .isoformat().replace('+00:00','Z'))

    def set_events(self,*events):
        self.snapshot=SecuritySnapshot('ok',events,len(events)==3)

    def test_repeat_does_not_double_count(self):
        self.set_events(self.event(2),self.event(1,4624))
        self.assertEqual(self.monitor.poll().failures,1)
        self.assertEqual(self.monitor.poll().successes,1)
        self.assertEqual(self.monitor.poll().priority,'undetermined')
        self.set_events(self.event(3),self.event(2),self.event(1,4624))
        report=self.monitor.poll()
        self.assertEqual((report.visibility,report.priority,report.failures),('limited','review',2))

    def test_overlapping_rotation_and_expiry(self):
        self.set_events(self.event(3),self.event(2),self.event(1))
        self.assertEqual(self.monitor.poll().failures,3)
        self.set_events(self.event(4,4624),self.event(3),self.event(2))
        self.assertEqual(self.monitor.poll().failures,3)
        self.now=1050
        self.assertEqual(self.monitor.poll().failures,0)

    def test_no_overlap_latches(self):
        self.set_events(self.event(1))
        self.monitor.poll()
        self.set_events(self.event(4),self.event(3),self.event(2))
        self.assertEqual(self.monitor.poll().visibility,'degraded')
        self.set_events(self.event(1))
        self.assertEqual(self.monitor.poll().visibility,'degraded')

    def test_mutated_record_rejected(self):
        self.set_events(self.event(1))
        self.monitor.poll()
        self.set_events(self.event(1,4624))
        self.assertEqual(self.monitor.poll().visibility,'degraded')

    def test_disappearing_middle_record_rejected(self):
        self.set_events(self.event(3),self.event(2),self.event(1))
        self.monitor.poll()
        self.set_events(self.event(3),self.event(1))
        self.assertEqual(self.monitor.poll().visibility,'degraded')

    def test_clock_rollback_and_gap(self):
        for now in (999,1061):
            monitor=AuthenticationMonitor(clock=lambda:self.now,source=lambda **kw:self.snapshot)
            self.now=1000
            monitor.poll()
            self.now=now
            self.assertEqual(monitor.poll().visibility,'degraded')

    def test_future_and_duplicate_records_rejected(self):
        for events in ((self.event(1,stamp=1001),),(self.event(1),self.event(1))):
            self.set_events(*events)
            monitor=AuthenticationMonitor(limit=3,clock=lambda:self.now,source=lambda **kw:self.snapshot)
            self.assertEqual(monitor.poll().visibility,'degraded')

    def test_empty_is_not_assurance(self):
        report=self.monitor.poll()
        self.assertEqual((report.visibility,report.priority),('limited','undetermined'))
        self.snapshot=SecuritySnapshot('unavailable')
        self.assertEqual(self.monitor.poll().visibility,'degraded')


    def test_record_arriving_during_collection_is_accepted(self):
        def source(**kw):
            self.now=1001
            return SecuritySnapshot('ok',(self.event(1,stamp=1001),))
        monitor=AuthenticationMonitor(clock=lambda:self.now,source=source)
        self.assertEqual(monitor.poll().failures,1)

    def test_clock_rollback_during_collection_degrades(self):
        def source(**kw):
            self.now=999
            return SecuritySnapshot('ok')
        monitor=AuthenticationMonitor(clock=lambda:self.now,source=source)
        self.assertEqual(monitor.poll().visibility,'degraded')
