"""Authentication snapshot parsing and actual read-only Windows access."""
import sys
import unittest
from unittest.mock import patch
from bastion import windows_security_log as log

EVENT='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><TimeCreated SystemTime="2026-12-08T05:00:00.1234567Z"/><EventRecordID>123</EventRecordID><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">PRIVATE-FIXTURE</Data></EventData></Event>'


def envelope(*events):
    return ('<Events>'+''.join(events)+'</Events>').encode('utf-16-le')


class SecuritySnapshotTests(unittest.TestCase):
    def test_metadata_only(self):
        items=log._parse(envelope(EVENT),1)
        self.assertEqual(items,(log.AuthenticationEvent(123,4625,
                         '2026-12-08T05:00:00.1234567Z'),))
        self.assertNotIn('PRIVATE-FIXTURE',repr(items))

    def test_success_and_failure_codes(self):
        other=EVENT.replace('4625','4624').replace('123</EventRecordID>','124</EventRecordID>')
        self.assertEqual([e.event_id for e in log._parse(envelope(other,EVENT),2)],[4624,4625])

    def test_invalid_metadata_rejected(self):
        for event in (EVENT.replace('4625','9999'),EVENT.replace('Security</Channel>','System</Channel>'),
                      EVENT.replace('123</EventRecordID>','0</EventRecordID>'),
                      EVENT.replace('2026-12-08','2026-13-08'),
                      EVENT.replace('Microsoft-Windows-Security-Auditing','Other')):
            with self.subTest(event=event):
                with self.assertRaises(ValueError):
                    log._parse(envelope(event),1)

    def test_duplicate_and_over_limit_rejected(self):
        with self.assertRaises(ValueError):
            log._parse(envelope(EVENT,EVENT),2)
        with self.assertRaises(ValueError):
            log._parse(envelope(EVENT,EVENT),1)

    def test_empty_and_oversized(self):
        self.assertEqual(log._parse(envelope(),1),())
        with self.assertRaises(ValueError):
            log._parse(b'x'*(log._MAX_BYTES+1),1)

    def test_reject_dtd(self):
        with self.assertRaises(ValueError):
            log._parse('<!DOCTYPE Events><Events/>'.encode('utf-16-le'),1)

    def test_invalid_limit(self):
        for limit in (True,0,65,'1'):
            with self.assertRaises(ValueError):
                log.read_authentication_snapshot(limit=limit)

    def test_query_failure_not_empty_success(self):
        with patch.object(log.sys,'platform','win32'),patch.object(log,'_system_tool',return_value='fixture'),patch.object(log.subprocess,'run',side_effect=OSError):
            self.assertEqual(log.read_authentication_snapshot().status,'unavailable')


@unittest.skipUnless(sys.platform=='win32','native Windows required')
class NativeSecuritySnapshotTests(unittest.TestCase):
    def test_actual_security_log_read(self):
        snapshot=log.read_authentication_snapshot(limit=8)
        self.assertEqual(snapshot.status,'ok')
        self.assertLessEqual(len(snapshot.events),8)
        self.assertTrue(all(e.event_id in (4624,4625) for e in snapshot.events))
        self.assertEqual(snapshot.limit_reached,len(snapshot.events)==8)
        # Only aggregate count; no raw event, user, host or IP in CI output.
        print('NATIVE_AUTH_EVENT_COUNT='+str(len(snapshot.events)),flush=True)
