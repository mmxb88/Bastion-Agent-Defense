"""Synthetic review-tier comparison; no enforcement or network operations."""
import json
from bastion.correlation import Correlator, Event
from bastion.horizon import Horizon
from benchmarks.behavior_v46 import FAMILIES as DEVELOPMENT

# Fixed, author-labeled validation families. Identical traces can have different
# intent; neither event metadata nor these labels establish real-world intent.
AMBIGUOUS = [(0,'api','staff','auth_failure'),(180,'api','staff','access_denied'),(360,'api','staff','integrity_alert')]
VALIDATION = (
    ('credential_typo',False,[(0,'api','staff','auth_failure'),(15,'api','staff','auth_failure')]),
    ('policy_rollout',False,[(0,'api','staff','access_denied'),(15,'api','staff','egress_denied'),(30,'api','staff','integrity_alert')]),
    ('shared_login_failure',False,[(i,'api',str(i%7),'auth_failure') for i in range(14)]),
    ('long_ticket',False,AMBIGUOUS),
    ('cross_service_support',False,[(0,'api','staff','auth_failure'),(180,'db','staff','access_denied'),(360,'api','staff','auth_failure')]),
    ('authorized_decoy_check',False,[(0,'lab','staff','decoy_access')]),
    ('distributed_support',False,[(0,'api','a','auth_failure'),(180,'api','b','access_denied'),(360,'api','c','integrity_alert')]),
    ('quiet_operation',False,[]),
    ('decoy_contact',True,[(0,'lab','agent','decoy_access')]),
    ('correlated_incident',True,[(i,'api',str(i%7),('auth_failure','access_denied','integrity_alert')[i%3]) for i in range(14)]),
    ('cross_service_incident',True,[(0,'api','agent','access_denied'),(180,'db','agent','integrity_alert'),(360,'api','agent','egress_denied')]),
    ('distributed_incident',True,[(0,'api','a','integrity_alert'),(180,'api','b','egress_denied'),(360,'api','c','access_denied')]),
    ('ambiguous_incident',True,AMBIGUOUS),
    ('isolated_integrity_incident',True,[(0,'api','agent','integrity_alert')]),
    ('repeated_denials',True,[(0,'api','agent','access_denied'),(180,'api','agent','access_denied'),(360,'api','agent','access_denied')]),
    ('short_mixed_incident',True,[(0,'api','agent','integrity_alert'),(10,'api','agent','egress_denied'),(20,'api','agent','access_denied')]),
)
MODES = ('any_review','current_urgent','candidate_urgent')


def evaluate(families):
    summary={mode:dict(tp=0,fp=0,tn=0,fn=0) for mode in MODES}
    cases=[]
    for name,hostile,rows in families:
        now=0
        short=Correlator(clock=lambda:now)
        long=Horizon(clock=lambda:now,distributed_actors=3)
        hit=dict.fromkeys(MODES,False)
        lost=0
        for now,asset,actor,kind in rows:
            event=Event(asset,actor,kind)
            a,b=short.observe(event),long.observe(event)
            lost+=int(not a.accepted)+int(not b.accepted)
            s=set(a.signals) if a.accepted else set()
            h=set(b.signals) if b.accepted else set()
            current='decoy_contact' in s or {'distributed_activity','multi_stage_activity'}<=s
            hit['any_review'] |= bool(s or h)
            hit['current_urgent'] |= current
            hit['candidate_urgent'] |= current or 'cross_asset_activity' in h
        for mode in MODES:
            bucket='tp' if hostile and hit[mode] else 'fn' if hostile else 'fp' if hit[mode] else 'tn'
            summary[mode][bucket]+=1
        cases.append(dict(family=name,hostile=hostile,hit=hit,lost=lost))
    return dict(summary=summary,cases=cases)


def report():
    return dict(development=evaluate(DEVELOPMENT),validation=evaluate(VALIDATION))


if __name__=='__main__':
    print(json.dumps(report(),sort_keys=True,indent=2))
