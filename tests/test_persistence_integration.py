import tempfile
import unittest
from pathlib import Path
from time import perf_counter,sleep
from bastion.audit import Audit
from bastion.checkpoint_store import CheckpointStore
from bastion.endpoint_journal import EndpointJournal
from bastion.endpoint_review import EndpointReview
from bastion.process_monitor import ProcessMonitor
from bastion.windows_process_identity import ProcessIdentity
from bastion.windows_process_sensor import ProcessSample
from bastion.windows_host_tcp_review import HostTcpReview
from bastion.windows_persistence_review import PersistenceMonitor
from bastion.windows_service_review import ServiceMonitor
from bastion.windows_task_review import TaskMonitor
from bastion.persistence_review import PersistenceSensors
from bastion.telemetry import Collector,Envelope,sign
from bastion.correlation import Event


class PersistenceIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        audit=Audit(root/'audit.db',b'a'*32,stream='endpoint')
        anchor=CheckpointStore(root/'anchor.db',b'b'*32,instance='lab',stream='endpoint',initialize=True)
        self.journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
        self.startup={}
        self.services={}
        self.tasks={}
        self.tick=0
        self.task_calls=0
        def task_source():
            self.task_calls+=1
            return self.tasks
        self.sensors=PersistenceSensors(startup=PersistenceMonitor(source=lambda:self.startup),
            services=ServiceMonitor(source=lambda:self.services),tasks=TaskMonitor(source=task_source),
            clock=lambda:self.tick)
        identity=ProcessIdentity(42,100)
        monitor=ProcessMonitor(interval=.02,observation_clock=perf_counter,
                               source=lambda:(ProcessSample(42,1,'fixture.exe'),))
        self.key=b'k'*32
        self.host=HostTcpReview('observed')
        self.session=EndpointReview('lab',{'sensor':Collector(self.key,frozenset({'lab'}),frozenset({'decoy_access'}))},
            audience='lab',monitor=monitor,identity=identity,identity_source=lambda pid:identity,
            tcp_source=lambda **kw:(),wall_clock=lambda:100,journal=self.journal,
            host_tcp_source=lambda:self.host,persistence_sensors=self.sensors)
        self.addCleanup(self.session.close)
        self.session.start()
        deadline=perf_counter()+5
        while perf_counter()<deadline:
            if self.session.poll().visibility=='limited':
                break
            sleep(.03)
        else:
            self.fail('baseline unavailable')

    def test_startup_and_services_changes_are_retained(self):
        self.startup[(256,'Run','fixture')]=b'a'*32
        self.services['fixture']=b'b'*32
        report=self.session.poll()
        self.assertEqual((report.priority,report.triage,report.evidence),('review','review','retained'))
        self.assertIn('startup_configuration_changed',report.signals)
        self.assertIn('service_configuration_changed',report.signals)
        self.assertEqual(self.journal.latest().priority,'review')

    def test_task_sampling_and_cached_state(self):
        calls=self.task_calls
        self.tasks['a'*64]=b'a'*32
        self.tick=29
        self.assertEqual(self.session.poll().persistence.tasks.status,'cached')
        self.assertEqual(self.task_calls,calls)
        self.tick=30
        report=self.session.poll()
        self.assertIn('task_configuration_changed',report.signals)
        self.assertEqual(report.priority,'review')
        self.assertEqual(self.task_calls,calls+1)
        self.assertNotIn('task_configuration_changed',self.session.poll().signals)

    def test_change_preserved_when_other_source_fails(self):
        self.startup[(256,'Run','fixture')]=b'a'*32
        self.services['fixture']=b'bad'
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority),('degraded','review'))
        self.assertIn('persistence_visibility_degraded',report.signals)
        self.assertIn('startup_configuration_changed',report.signals)
        self.assertEqual(self.session.poll().visibility,'degraded')

    def test_urgent_event_survives_visibility_loss(self):
        event=Envelope('sensor','lab','one',100,Event('lab','fixture','decoy_access'))
        self.assertEqual(self.session.ingest(event,sign(event,self.key)).tier,'urgent_review')
        self.services['fixture']=b'bad'
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.triage),
                         ('degraded','urgent_review','urgent_review'))

    def test_network_cooccurrence_not_attribution(self):
        self.services['fixture']=b'b'*32
        self.host=HostTcpReview('review',40,0,0,1)
        report=self.session.poll()
        self.assertIn('persistence_network_cooccurrence',report.signals)
        self.assertEqual(report.priority,'review')

    def test_reference_drift_retained_on_first_post_restart_observation(self):
        from bastion.persistence_baseline import PersistenceBaseline
        from bastion.anchored_persistence import open_anchors,pin_once,AnchoredPersistenceBaseline
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        baseline=PersistenceBaseline(b'a'*32,'lab')
        anchors=open_anchors(root/'p.db',root/'w.db',b'b'*32,b'c'*32,
                            installation='lab',initialize=True)
        raw=pin_once(baseline,anchors,{'startup':{},'services':{},'tasks':{}})
        self.services['fixture']=b'x'*32
        self.session._persistence=PersistenceSensors(
            startup=PersistenceMonitor(source=lambda:self.startup),
            services=ServiceMonitor(source=lambda:self.services),
            tasks=TaskMonitor(source=lambda:self.tasks),
            reference=AnchoredPersistenceBaseline(baseline,anchors,raw))
        report=self.session.poll()
        self.assertEqual(report.persistence.services.status,'baseline')
        self.assertEqual(report.persistence.reference_changed,('services',))
        self.assertIn('services_reference_changed',report.signals)
        self.assertEqual((report.priority,report.evidence),('review','retained'))
        self.assertEqual(self.journal.latest().categories,32)
        self.assertEqual(self.session.poll().evidence,'unchanged')

    def _protected_fixture(self):
        from hashlib import sha256
        from bastion.protected_file_review import ProtectedFileMonitor
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).resolve()
        fixture=root/'fixture.txt'
        fixture.write_bytes(b'approved')
        self.session._protected_files=ProtectedFileMonitor(root,{'fixture.txt':sha256(b'approved').hexdigest()})
        return fixture

    def test_protected_file_drift_retained_without_raw_path(self):
        fixture=self._protected_fixture()
        self.assertEqual(self.session.poll().protected_files.status,'matched')
        fixture.write_bytes(b'changed')
        report=self.session.poll()
        self.assertEqual((report.priority,report.triage,report.evidence),('review','review','retained'))
        self.assertEqual(self.journal.latest().categories,512)
        self.assertIn('protected_files_reference_changed',report.signals)
        self.assertNotIn(str(fixture),repr(report))
        self.assertEqual(self.session.poll().evidence,'unchanged')

    def test_protected_file_loss_preserves_urgent_event(self):
        fixture=self._protected_fixture()
        fixture.unlink()
        event=Envelope('sensor','lab','protected-one',100,Event('lab','fixture','decoy_access'))
        self.assertEqual(self.session.ingest(event,sign(event,self.key)).tier,'urgent_review')
        report=self.session.poll()
        self.assertEqual((report.priority,report.triage),('urgent_review','urgent_review'))
        self.assertEqual(report.protected_files.missing,1)
        self.assertTrue(self.journal.latest().categories&512)

    def test_protected_file_unavailable_is_not_clean(self):
        import os
        fixture=self._protected_fixture()
        os.link(fixture,fixture.with_name('alias'))
        report=self.session.poll()
        self.assertEqual(report.visibility,'degraded')
        self.assertEqual(report.protected_files.unavailable,1)
        self.assertEqual(self.journal.latest().categories,768)

    def test_policy_integrity_fault_retained_urgent(self):
        from bastion.protected_file_policy import load_policy
        from hashlib import sha256
        import json
        fixture=self._protected_fixture()
        policy=fixture.parent/'policy.json'
        raw=json.dumps({'schema':1,'root':str(fixture.parent),
                        'files':{'fixture.txt':sha256(b'approved').hexdigest()}}).encode()
        policy.write_bytes(raw)
        self.session._protected_files=load_policy(policy,sha256(raw).hexdigest())
        self.assertEqual(self.session.poll().protected_files.status,'matched')
        policy.write_bytes(raw+b' ')
        result=self.session.poll()
        self.assertEqual((result.visibility,result.priority,result.triage,result.evidence),
                         ('degraded','urgent_review','urgent_review','retained'))
        self.assertIn('protected_policy_integrity_unavailable',result.signals)
        self.assertEqual(self.journal.latest().categories,768)
        policy.write_bytes(raw)
        self.assertTrue(self.session.poll().protected_files.policy_fault)

    def test_partial_reference_drift_on_first_poll_with_other_sensor_failed(self):
        from bastion.persistence_baseline import PersistenceBaseline
        from bastion.anchored_persistence import open_anchors,pin_once,AnchoredPersistenceBaseline
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        baseline=PersistenceBaseline(b'a'*32,'lab')
        anchors=open_anchors(root/'p.db',root/'w.db',b'b'*32,b'c'*32,
                            installation='lab',initialize=True)
        raw=pin_once(baseline,anchors,{'startup':{},'services':{},'tasks':{}})
        self.services['fixture']=b'x'*32
        self.tasks['a'*64]=b'bad'
        self.session._persistence=PersistenceSensors(
            startup=PersistenceMonitor(source=lambda:self.startup),
            services=ServiceMonitor(source=lambda:self.services),
            tasks=TaskMonitor(source=lambda:self.tasks),
            reference=AnchoredPersistenceBaseline(baseline,anchors,raw))
        report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.triage,report.evidence),
                         ('degraded','review','review','retained'))
        self.assertEqual(report.persistence.services.status,'baseline')
        self.assertEqual(report.persistence.tasks.status,'unavailable')
        self.assertEqual(report.persistence.reference_changed,('services',))
        self.assertIn('services_reference_changed',report.signals)
        self.assertNotIn('tasks_reference_changed',report.signals)
        first=self.journal.latest()
        self.assertEqual(first.categories,288)
        self.assertEqual(self.session.poll().visibility,'degraded')
        self.assertIn(first,self.journal.recent())
        self.assertEqual(self.journal.latest().categories,256)

    def test_cached_reference_drift_retained_without_fresh_cooccurrence(self):
        from bastion.persistence_baseline import PersistenceBaseline
        from bastion.anchored_persistence import open_anchors,pin_once,AnchoredPersistenceBaseline
        from bastion.windows_endpoint_status import _encode
        from bastion.windows_endpoint_observer import decode
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        baseline=PersistenceBaseline(b'a'*32,'lab')
        anchors=open_anchors(root/'p.db',root/'w.db',b'b'*32,b'c'*32,
                            installation='lab',initialize=True)
        raw=pin_once(baseline,anchors,{'startup':{},'services':{},'tasks':{}})
        self.tasks['a'*64]=b'x'*32
        self.session._persistence=PersistenceSensors(
            startup=PersistenceMonitor(source=lambda:self.startup),
            services=ServiceMonitor(source=lambda:self.services),
            tasks=TaskMonitor(source=lambda:self.tasks),
            reference=AnchoredPersistenceBaseline(baseline,anchors,raw),
            clock=lambda:self.tick)
        first=self.session.poll()
        self.assertIn('tasks_reference_changed',first.signals)
        self.assertEqual(self.journal.latest().categories,64)
        self.host=HostTcpReview('review',40,0,0,1)
        self.tick=1
        cached=self.session.poll()
        self.assertEqual(cached.persistence.tasks.status,'cached')
        self.assertIn('tasks_reference_changed_cached',cached.signals)
        self.assertNotIn('tasks_reference_changed',cached.signals)
        self.assertNotIn('persistence_network_cooccurrence',cached.signals)
        self.assertEqual(cached.priority,'review')
        self.assertEqual(self.journal.latest().categories,66)
        self.assertEqual(dict(decode(_encode(cached)).sensors)['tasks'],'cached')
        # Another independently fresh source still permits cooccurrence.
        self.services['fixture']=b'y'*32
        self.tick=2
        mixed=self.session.poll()
        self.assertIn('tasks_reference_changed_cached',mixed.signals)
        self.assertIn('services_reference_changed',mixed.signals)
        self.assertIn('persistence_network_cooccurrence',mixed.signals)
        self.assertEqual(self.journal.latest().categories,98)
        self.tick=30
        fresh=self.session.poll()
        self.assertIn('tasks_reference_changed',fresh.signals)
        self.assertIn('persistence_network_cooccurrence',fresh.signals)
        self.assertEqual(dict(decode(_encode(fresh)).sensors)['tasks'],'review')

        # Restoring a task between samples must not retroactively turn the
        # previous observation into a fresh match.
        self.tasks.clear()
        self.tick=31
        waiting=self.session.poll()
        self.assertIn('tasks_reference_changed_cached',waiting.signals)
        self.assertEqual(dict(decode(_encode(waiting)).sensors)['tasks'],'cached')
        self.tick=60
        restored=self.session.poll()
        self.assertNotIn('tasks',restored.persistence.reference_changed)
        self.assertIn('task_configuration_changed',restored.signals)
        self.assertNotIn('tasks_reference_changed_cached',restored.signals)


    def test_process_persistence_cooccurrence_requires_new_change(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            self.services['fixture']=b'z'*32
            report=self.session.poll()
            self.assertIn('process_persistence_cooccurrence',report.signals)
            self.assertEqual((report.priority,report.triage),('review','review'))
            self.assertEqual(self.journal.latest().categories,33)
            self.assertNotIn('process_persistence_cooccurrence',self.session.poll().signals)

    def test_cached_task_change_does_not_repeat_process_cooccurrence(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            self.tasks['a'*64]=b'z'*32
            self.tick=30
            self.assertIn('process_persistence_cooccurrence',self.session.poll().signals)
            self.tick=31
            report=self.session.poll()
            self.assertEqual(report.persistence.tasks.status,'cached')
            self.assertNotIn('process_persistence_cooccurrence',report.signals)

    def test_process_persistence_cooccurrence_refused_on_visibility_loss(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            self.startup[(256,'Run','fixture')]=b'z'*32
            self.services['fixture']=b'bad'
            report=self.session.poll()
            self.assertEqual(report.visibility,'degraded')
            self.assertIn('startup_configuration_changed',report.signals)
            self.assertNotIn('process_persistence_cooccurrence',report.signals)

    def test_process_persistence_cooccurrence_not_attributed_to_routine_process(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        routine=Review('routine',Assessment('routine'))
        with patch.object(self.session._process,'poll',return_value=routine):
            self.services['fixture']=b'z'*32
            report=self.session.poll()
            self.assertEqual(report.priority,'review')
            self.assertNotIn('process_persistence_cooccurrence',report.signals)


    def test_process_network_protected_file_combination(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        fixture=self._protected_fixture()
        fixture.write_bytes(b'changed')
        self.host=HostTcpReview('review',40,0,0,1)
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertIn('process_protected_files_cooccurrence',report.signals)
        self.assertIn('network_protected_files_cooccurrence',report.signals)
        self.assertIn('process_network_protected_files_cooccurrence',report.signals)
        self.assertEqual((report.priority,report.triage),('review','review'))
        self.assertEqual(self.journal.latest().categories,515)

    def test_protected_file_combination_refused_on_visibility_loss(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        fixture=self._protected_fixture()
        fixture.write_bytes(b'changed')
        self.host=HostTcpReview('review',40,0,0,1)
        self.services['fixture']=b'bad'
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual(report.visibility,'degraded')
        self.assertIn('protected_files_reference_changed',report.signals)
        self.assertNotIn('process_protected_files_cooccurrence',report.signals)
        self.assertNotIn('network_protected_files_cooccurrence',report.signals)
        self.assertNotIn('process_network_protected_files_cooccurrence',report.signals)

    def test_matched_protected_files_do_not_create_combined_signal(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        self._protected_fixture()
        self.host=HostTcpReview('review',40,0,0,1)
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual(report.protected_files.status,'matched')
        self.assertNotIn('process_protected_files_cooccurrence',report.signals)
        self.assertNotIn('network_protected_files_cooccurrence',report.signals)
        self.assertNotIn('process_network_protected_files_cooccurrence',report.signals)

    def test_network_and_protected_files_without_process_activity(self):
        fixture=self._protected_fixture()
        fixture.unlink()
        self.host=HostTcpReview('review',40,0,0,1)
        report=self.session.poll()
        self.assertIn('network_protected_files_cooccurrence',report.signals)
        self.assertNotIn('process_network_protected_files_cooccurrence',report.signals)
        self.assertEqual(report.priority,'review')


    def test_protected_cooccurrence_rearms_only_after_confirmed_match(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        fixture=self._protected_fixture()
        self.host=HostTcpReview('review',40,0,0,1)
        active=Review('review',Assessment('review',('appearance_burst',),20))
        signal='process_network_protected_files_cooccurrence'
        with patch.object(self.session._process,'poll',return_value=active):
            fixture.write_bytes(b'changed')
            first=self.session.poll()
            self.assertIn(signal,first.signals)
            self.assertEqual(first.priority,'review')
            second=self.session.poll()
            self.assertNotIn(signal,second.signals)
            self.assertIn('protected_files_reference_changed',second.signals)
            self.assertEqual(second.priority,'review')
            fixture.write_bytes(b'approved')
            self.assertEqual(self.session.poll().protected_files.status,'matched')
            fixture.write_bytes(b'changed again')
            self.assertIn(signal,self.session.poll().signals)

    def test_protected_cooccurrence_not_rearmed_by_unavailable_observation(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        from bastion.protected_file_review import ProtectedFileMonitor,ProtectedFileReview
        fixture=self._protected_fixture()
        self.host=HostTcpReview('review',40,0,0,1)
        active=Review('review',Assessment('review',('appearance_burst',),20))
        signal='process_network_protected_files_cooccurrence'
        with patch.object(self.session._process,'poll',return_value=active):
            fixture.write_bytes(b'changed')
            self.assertIn(signal,self.session.poll().signals)
            with patch.object(ProtectedFileMonitor,'poll',return_value=ProtectedFileReview('unavailable',unavailable=1)):
                report=self.session.poll()
                self.assertEqual(report.visibility,'degraded')
                self.assertNotIn(signal,report.signals)
            self.assertNotIn(signal,self.session.poll().signals)

    def test_new_source_combination_emitted_once_during_same_drift(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        fixture=self._protected_fixture()
        fixture.write_bytes(b'changed')
        active=Review('review',Assessment('review',('appearance_burst',),20))
        with patch.object(self.session._process,'poll',return_value=active):
            first=self.session.poll()
            self.assertIn('process_protected_files_cooccurrence',first.signals)
            self.assertNotIn('process_network_protected_files_cooccurrence',first.signals)
            self.host=HostTcpReview('review',40,0,0,1)
            second=self.session.poll()
            self.assertNotIn('process_protected_files_cooccurrence',second.signals)
            self.assertIn('network_protected_files_cooccurrence',second.signals)
            self.assertIn('process_network_protected_files_cooccurrence',second.signals)
            self.assertNotIn('process_network_protected_files_cooccurrence',self.session.poll().signals)


    def test_late_correlation_preserves_independent_findings(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        fixture=self._protected_fixture()
        fixture.write_bytes(b'changed')
        self.services['fixture']=b'z'*32
        self.host=HostTcpReview('review',40,0,0,1)
        active=Review('review',Assessment('review',('appearance_burst',),20))
        ticks=iter((100,111))
        self.session._correlation_last=None
        self.session._correlation_clock=lambda:next(ticks)
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual(report.priority,'review')
        self.assertIn('protected_files_reference_changed',report.signals)
        self.assertIn('service_configuration_changed',report.signals)
        self.assertNotIn('process_persistence_cooccurrence',report.signals)
        self.assertNotIn('process_network_protected_files_cooccurrence',report.signals)

    def test_correlation_cycle_boundary(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst',),20))
        self.services['fixture']=b'z'*32
        ticks=iter((100,110))
        self.session._correlation_last=None
        self.session._correlation_clock=lambda:next(ticks)
        with patch.object(self.session._process,'poll',return_value=active):
            self.assertIn('process_persistence_cooccurrence',self.session.poll().signals)

    def test_uncertain_correlation_clock_never_creates_new_combination(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst',),20))
        fixture=self._protected_fixture()
        fixture.unlink()
        for ticks in ((100,99),(True,100),(100,float('nan'))):
            with self.subTest(ticks=ticks):
                iterator=iter(ticks)
                self.session._correlation_last=None
                self.session._correlation_clock=lambda:next(iterator)
                with patch.object(self.session._process,'poll',return_value=active):
                    report=self.session.poll()
                self.assertIn('protected_files_reference_changed',report.signals)
                self.assertNotIn('process_protected_files_cooccurrence',report.signals)
                self.assertEqual(report.priority,'review')


    def test_calibration_busy_workload_observe_without_erasing_review(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst','parent_pid_activity'),24))
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual((report.priority,report.triage),('review','observe'))
        self.assertEqual(self.journal.latest().categories,1)

    def test_calibration_same_busy_workload_with_independent_drift(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst','parent_pid_activity'),24))
        fixture=self._protected_fixture()
        fixture.write_bytes(b'changed')
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual((report.priority,report.triage),('review','review'))
        self.assertEqual(self.journal.latest().categories,513)

    def test_calibration_late_cycle_cannot_downgrade_busy_workload(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst','parent_pid_activity'),24))
        self.session._correlation_last=None
        ticks=iter((100,111))
        self.session._correlation_clock=lambda:next(ticks)
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual((report.priority,report.triage),('review','review'))

    def test_calibration_churn_or_metadata_change_requires_review(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        for signals in (('appearance_burst','process_churn'),('metadata_change_observed',)):
            with self.subTest(signals=signals):
                active=Review('review',Assessment('review',signals,24))
                with patch.object(self.session._process,'poll',return_value=active):
                    report=self.session.poll()
                self.assertEqual((report.priority,report.triage),('review','review'))

    def test_calibration_degraded_coverage_cannot_downgrade_busy_workload(self):
        from unittest.mock import patch
        from bastion.process_review import Review
        from bastion.process_behavior import Assessment
        active=Review('review',Assessment('review',('appearance_burst',),24))
        self.services['fixture']=b'bad'
        with patch.object(self.session._process,'poll',return_value=active):
            report=self.session.poll()
        self.assertEqual((report.visibility,report.priority,report.triage),('degraded','review','review'))
