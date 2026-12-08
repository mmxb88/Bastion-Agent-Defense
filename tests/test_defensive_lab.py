"""Safe fixture-based characterization, not malware or field efficacy testing."""
import unittest
from time import perf_counter,sleep
from bastion.authentication_review import AuthenticationMonitor
from bastion.correlation import Event
from bastion.endpoint_review import EndpointReview
from bastion.process_monitor import ProcessMonitor
from bastion.telemetry import Collector,Envelope,sign
from bastion.windows_process_identity import ProcessIdentity
from bastion.windows_process_sensor import ProcessSample
from bastion.windows_security_log import AuthenticationEvent,SecuritySnapshot
from bastion.windows_tcp_sensor import TcpEndpoint

KEY=b'fixture-key-not-for-production!!'
BASE=(ProcessSample(42,1,'lab.exe'),)
BUSY=BASE+tuple(ProcessSample(i,42,'worker.exe') for i in range(43,47))


class DefensiveLabTests(unittest.TestCase):
    def run_case(self,name,*,busy=False,failures=0,successes=0,listener=False,
                 urgent=False,fault=None,expected_triage=None):
        state={'samples':BASE,'snapshot':SecuritySnapshot('ok'),'listener':False}
        identity=ProcessIdentity(42,100)
        def tcp(**kw):
            if state.get('tcp_fault'):
                raise OSError('fixture sensor unavailable')
            return (TcpEndpoint(4,'127.0.0.1',1234,None,None,2,42),) if state['listener'] else ()
        monitor=ProcessMonitor(interval=.01,observation_clock=perf_counter,
                               source=lambda:state['samples'])
        auth=AuthenticationMonitor(limit=16,threshold=3,clock=lambda:100,
                                   source=lambda **kw:state['snapshot'])
        review=EndpointReview('lab-host',{'sensor':Collector(KEY,frozenset({'lab-host'}),
            frozenset({'decoy_access'}))},audience='lab',monitor=monitor,identity=identity,
            burst=3,parent_burst=3,churn=3,wall_clock=lambda:100,
            identity_source=lambda pid:identity,tcp_source=tcp,authentication_monitor=auth)
        def wait_for(predicate):
            deadline=perf_counter()+3
            while perf_counter()<deadline:
                report=review.poll()
                if predicate(report):
                    return report
                if report.visibility=='degraded':
                    self.fail('unexpected sensor fault')
                sleep(.02)
            self.fail('fixture deadline exceeded')
        try:
            review.start()
            wait_for(lambda r:r.visibility=='limited')
            begin=perf_counter()
            if urgent:
                event=Envelope('sensor','lab','fixture-one',100,Event('lab-host','fixture','decoy_access'))
                self.assertEqual(review.ingest(event,sign(event,KEY)).tier,'urgent_review')
            if busy:
                state['samples']=BUSY
                wait_for(lambda r:r.process.process is not None and r.process.process.status=='review')
            rows=tuple(AuthenticationEvent(i+1,4625 if i<failures else 4624,
                '1970-01-01T00:01:39Z') for i in range(failures+successes))
            state['snapshot']=SecuritySnapshot('ok',tuple(reversed(rows)))
            state['listener']=listener
            if fault in ('tcp','multiple'):
                state['tcp_fault']=True
            if fault in ('auth','multiple'):
                state['snapshot']=SecuritySnapshot('unavailable')
            if fault in ('process','multiple'):
                self.assertTrue(monitor.close())
            report=review.poll()
            elapsed=(perf_counter()-begin)*1000
            # Record only synthetic scenario name, priority and observation latency.
            print(f'LAB_CASE={name},{report.visibility},{report.priority},{elapsed:.3f}ms',flush=True)
            if expected_triage is not None:
                self.assertEqual(report.triage,expected_triage)
            print(f'LAB_TRIAGE={name},{report.triage}',flush=True)
            if fault in ('process','multiple') and urgent:
                again=review.poll()
                self.assertEqual((again.visibility,again.priority,again.triage),
                                 ('degraded','urgent_review','urgent_review'))
            return report.visibility,report.priority
        finally:
            self.assertTrue(review.close(2))

    def test_characterization_matrix(self):
        cases=(
            ('quiet','benign',{},('limited','undetermined')),
            ('successful_auth','benign',{'successes':4},('limited','undetermined')),
            ('busy_workers','benign',{'busy':True},('limited','review')),
            ('failed_auth','review_fixture',{'failures':3},('limited','review')),
            ('combined_activity','review_fixture',{'busy':True,'failures':3,'listener':True},('limited','review')),
            ('signed_decoy','review_fixture',{'urgent':True},('limited','urgent_review')),
            ('tcp_loss','fault',{'fault':'tcp'},('degraded','undetermined')),
            ('auth_loss','fault',{'fault':'auth'},('degraded','undetermined')),
            ('process_loss_with_alert','fault',{'fault':'process','urgent':True},('degraded','urgent_review')),
        )
        counters={'benign_review':0,'benign_total':0,'fixture_review':0,'fixture_total':0,'fault_degraded':0,'fault_total':0}
        for name,group,kwargs,expected in cases:
            with self.subTest(name=name):
                outcome=self.run_case(name,expected_triage='observe' if name=='busy_workers' else expected[1],**kwargs)
                self.assertEqual(outcome,expected)
                flagged=outcome[1] in ('review','urgent_review')
                if group=='benign':
                    counters['benign_total']+=1
                    counters['benign_review']+=int(flagged)
                elif group=='review_fixture':
                    counters['fixture_total']+=1
                    counters['fixture_review']+=int(flagged)
                else:
                    counters['fault_total']+=1
                    counters['fault_degraded']+=int(outcome[0]=='degraded')
        print('LAB_SUMMARY='+','.join(f'{k}:{v}' for k,v in counters.items()),flush=True)


    def test_multiple_failures_and_no_suppression(self):
        cases=(
            ('multi_loss','multiple',False,False,False,'undetermined'),
            ('multi_loss_urgent','multiple',False,False,True,'urgent_review'),
            ('busy_auth_loss','auth',True,False,False,'review'),
            ('busy_tcp_loss','tcp',True,False,False,'review'),
            ('busy_network',None,True,True,False,'review'),
            ('listener_only',None,False,True,False,'review'),
            ('busy_signed_decoy',None,True,False,True,'urgent_review'),
        )
        for name,fault,busy,listener,urgent,tier in cases:
            with self.subTest(name=name):
                # Degraded process/TCP states may remove process-only review,
                # but must not demote a still-valid signed urgent alert.
                visibility='degraded' if fault else 'limited'
                self.assertEqual(self.run_case(name,busy=busy,listener=listener,
                    urgent=urgent,fault=fault,expected_triage=tier),(visibility,tier))
