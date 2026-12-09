"""Synthetic observation campaign, not malware detection or live attack validation.

Labels identify expected observation signals. Benign maintenance can produce
the same signals; no real-world false-positive or detection rate is inferred.
No executable payloads, service modifications or external network operations.
"""
import unittest
from bastion.defense_cooccurrence import correlate,DefenseEpisode
from bastion.observation_continuity import Continuity
from bastion.policy_watch import PolicyObservation
from bastion.distribution_watch import DistributionObservation
from bastion.process_behavior import ProcessBehavior
from bastion.process_changes import Changes
from bastion.process_monitor import MonitorReport
from bastion.windows_process_sensor import ProcessSample


def assess(groups,*,status='healthy',now=110):
    engine=ProcessBehavior(clock=lambda:now)
    engine.consume(MonitorReport('healthy',(),1))
    batches=[]
    pid=1000
    for stamp,parents in groups:
        rows=[]
        for parent,count in parents:
            rows.extend(ProcessSample(p,parent,'fixture.exe') for p in range(pid,pid+count))
            pid+=count
        batches.append(Changes('observed',appeared=tuple(rows),observed_at=stamp))
    return engine.consume(MonitorReport(status,tuple(batches),len(batches)+1))


def defense(s,p,d,duration=1):
    return correlate(Continuity(s,None,0),PolicyObservation(p,None),
                     DistributionObservation(d,None),0,duration)


class DefenseCampaignTests(unittest.TestCase):
    def test_labelled_process_observations(self):
        cases=[
            ('idle',(),False,False),
            ('ordinary_launch',((100,((10,3),)),),False,False),
            ('busy_install',((100,((10,30),)),),False,False),
            ('repeat_workers',((100,((10,8),)),(105,((10,8),)),(110,((10,8),))),True,False),
            ('two_worker_groups',((100,((10,5),(20,5))),(105,((10,5),(20,5)))),False,True),
            ('separate_groups',((100,((10,10),)),(105,((20,10),))),False,False),
            ('both_patterns',((100,((10,5),(20,5))),(105,((10,5),(20,5))),
                              (110,((10,5),(20,5)))),True,True),
            ('equal_timestamps',((100,((10,10),)),(100,((20,10),))),False,False),
        ]
        for label,groups,repeated,multi in cases:
            with self.subTest(label=label):
                result=assess(groups)
                self.assertEqual('repeated_appearance_activity' in result.signals,repeated)
                self.assertEqual('multi_parent_repeated_activity' in result.signals,multi)
        print('V99_SYNTHETIC_PROCESS_CASES=8/8',flush=True)

    def test_defense_anomaly_matrix(self):
        # Enumerate independent confirmed abnormalities: 1 means current drift.
        reviewed=0
        for service in (0,1):
            for policy in (0,1):
                for dist in (0,1):
                    with self.subTest(service=service,policy=policy,distribution=dist):
                        result=defense('service_not_running' if service else 'recent_unverified',
                                       'changed' if policy else 'matched',
                                       'changed' if dist else 'matched')
                        expected=service+policy+dist>=2
                        self.assertEqual(result.status=='review',expected)
                        reviewed+=int(result.status=='review')
        self.assertEqual(reviewed,4)
        print('V99_SYNTHETIC_DEFENSE_CASES=8/8 multisource=4 single_or_clear=4',flush=True)

    def test_uncertainty_and_maintenance_are_not_attack_attribution(self):
        cases=[
            ('service_uncertain','unavailable','unavailable',1,'limited'),
            ('observation_gap','matched','matched',1,'limited'),
            ('service_not_running','changed','changed',11,'uncertain'),
            ('recent_unverified','changed','matched',1,'limited'),
            # Planned maintenance and unauthorized modification can appear identical.
            ('service_not_running','changed','matched',1,'review'),
        ]
        for s,p,d,t,expected in cases:
            with self.subTest(s=s,p=p,d=d,t=t):
                result=defense(s,p,d,t)
                self.assertEqual(result.status,expected)
                self.assertNotIn('attack',result.status)
        print('V99_SYNTHETIC_UNCERTAINTY_CASES=5/5 maintenance_ambiguity=retained',flush=True)

    def test_episode_timeline(self):
        episode=DefenseEpisode()
        sequence=[
            ('service_not_running','changed','matched',1,True),
            ('service_not_running','changed','matched',1,False),
            ('service_uncertain','unavailable','matched',1,False),
            ('service_not_running','changed','matched',1,False),
            ('service_not_running','changed','changed',1,True),
            ('recent_unverified','matched','matched',11,False),
            ('service_not_running','changed','changed',1,False),
            ('recent_unverified','matched','matched',1,False),
            ('service_not_running','changed','matched',1,True),
        ]
        for s,p,d,t,expected in sequence:
            self.assertEqual(episode.update(defense(s,p,d,t)),expected)
        print('V99_SYNTHETIC_EPISODE_CASES=9/9 notifications=3',flush=True)
