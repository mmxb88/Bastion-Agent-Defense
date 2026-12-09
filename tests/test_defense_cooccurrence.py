import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from bastion.defense_cooccurrence import correlate
from bastion.observation_continuity import Continuity
from bastion.policy_watch import PolicyObservation,PolicyWatch
from bastion.distribution_watch import DistributionObservation,DistributionWatch
from bastion.distribution_manifest import inventory
from bastion.continuity_monitor import monitor
from bastion.windows_endpoint_observer import Observation,ServiceState


class DefenseCooccurrenceTests(unittest.TestCase):
    def test_two_and_three_sources(self):
        service=Continuity('service_not_running','service_not_running',1)
        policy=PolicyObservation('changed','changed')
        distribution=DistributionObservation('changed','changed')
        self.assertEqual(correlate(service,policy,None,0,10).signals,('service','policy'))
        self.assertEqual(correlate(service,policy,distribution,0,10).signals,
                         ('service','policy','distribution'))

    def test_history_alone_never_correlates(self):
        result=correlate(Continuity('recent_unverified','service_not_running',2),
            PolicyObservation('matched','changed'),DistributionObservation('matched','changed'),0,1)
        self.assertEqual((result.status,result.signals),('observed',()))

    def test_unavailable_not_confirmed_tampering(self):
        result=correlate(Continuity('service_uncertain',None,1),
            PolicyObservation('unavailable','unavailable'),DistributionObservation('changed','changed'),0,1)
        self.assertEqual((result.status,result.signals),('limited',()))

    def test_bad_timing_never_creates_combination(self):
        service=Continuity('service_not_running',None,1)
        policy=PolicyObservation('missing','missing')
        for started,finished in ((0,10.01),(5,4),(None,5),(False,1),(0,float('nan'))):
            result=correlate(service,policy,None,started,finished)
            self.assertEqual((result.status,result.signals),('uncertain',()))

    def test_real_file_drift_and_stopped_service_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve()
            root=base/'endpoint'/'data'/'status'
            root.mkdir(parents=True)
            code=base/'code'
            code.mkdir()
            module=code/'module.py'
            module.write_bytes(b'original')
            manifest=inventory(code)
            dist=DistributionWatch(code,manifest,hashlib.sha256(manifest).hexdigest())
            module.write_bytes(b'changed')
            path=base/'policy.json'
            path.write_bytes(b'changed')
            policy=PolicyWatch(path,hashlib.sha256(b'original').hexdigest())
            output=base/'watch.jsonl'
            monitor(root,output,samples=1,source=lambda _:Observation(
                ServiceState('stopped'),None,'historical'),elapsed=lambda:0,wall=lambda:100,
                cycle_clock=lambda:0,policy_watch=policy,distribution_watch=dist)
            row=json.loads(output.read_text().splitlines()[1])
            self.assertEqual(row['defense_cooccurrence'],'review')
            self.assertEqual(row['defense_sources'],['service','policy','distribution'])
