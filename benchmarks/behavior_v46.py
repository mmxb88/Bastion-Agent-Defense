"""Offline synthetic observation benchmark; never an enforcement decision."""
import json
from bastion.correlation import Correlator, Event
from bastion.horizon import Horizon


# Abstract labels supplied by the scenario author, not inferred from signals.
FAMILIES = (
    ('routine_errors', False, [(0,'a','u','auth_failure'),(5,'a','u','access_denied')]),
    ('maintenance', False, [(0,'a','u','access_denied'),(30,'a','u','integrity_alert'),(60,'a','u','auth_failure')]),
    ('shared_outage', False, [(i,'a',str(i%6),'auth_failure') for i in range(12)]),
    ('long_support', False, [(0,'a','u','auth_failure'),(200,'a','u','access_denied'),(400,'a','u','auth_failure')]),
    ('quiet', False, []),
    ('single_error', False, [(0,'a','u','access_denied')]),
    ('decoy_incident', True, [(0,'a','u','decoy_access')]),
    ('mixed_incident', True, [(0,'a','u','auth_failure'),(10,'a','u','integrity_alert'),(20,'a','u','egress_denied')]),
    ('persistent_incident', True, [(0,'a','u','auth_failure'),(200,'a','u','integrity_alert'),(400,'b','u','access_denied')]),
    ('distributed_incident', True, [(0,'a','u','auth_failure'),(200,'a','v','access_denied'),(400,'a','w','integrity_alert')]),
    ('single_incident', True, [(0,'a','u','integrity_alert')]),
    ('repeated_incident', True, [(0,'a','u','access_denied'),(200,'a','u','access_denied'),(400,'a','u','access_denied')]),
)
MODES = ('short','long_actor','long_distributed')


def evaluate():
    report = {mode:dict(tp=0,fp=0,tn=0,fn=0,lost=0) for mode in MODES}
    cases = []
    for name, hostile, rows in FAMILIES:
        for variant in range(10):
            now = 0
            short = Correlator(clock=lambda:now)
            actor = Horizon(clock=lambda:now)
            distributed = Horizon(clock=lambda:now,distributed_actors=3)
            hit = dict.fromkeys(MODES,False)
            loss = dict.fromkeys(MODES,0)
            for offset, asset, identity, kind in rows:
                now = offset + variant * 17
                event = Event(asset+str(variant),identity+str(variant),kind)
                observations = (short.observe(event),actor.observe(event),distributed.observe(event))
                for mode, selected in zip(MODES, (observations[:1],observations[:2],(observations[0],observations[2]))):
                    hit[mode] |= any(o.accepted and bool(o.signals) for o in selected)
                    loss[mode] += sum(not o.accepted for o in selected)
            for mode in MODES:
                bucket = 'tp' if hostile and hit[mode] else 'fn' if hostile else 'fp' if hit[mode] else 'tn'
                report[mode][bucket] += 1
                report[mode]['lost'] += loss[mode]
            cases.append(dict(family=name,variant=variant,hostile=hostile,hit=hit,loss=loss))
    return dict(summary=report,cases=cases)


if __name__ == '__main__':
    print(json.dumps(evaluate(),sort_keys=True,indent=2))
