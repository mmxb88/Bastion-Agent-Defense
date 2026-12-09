"""Read-only operator recovery preflight; never restarts or repairs.

Use only with the installation and evidence writers quiescent, from a
separately trusted observer. A positive assessment is not authorization,
nor a guarantee against changes after the final observation.
"""
from dataclasses import dataclass
from math import isfinite
from time import monotonic
from .policy_watch import PolicyWatch,PolicyObservation
from .distribution_watch import DistributionWatch,DistributionObservation
from .continuity_anchor import verify_journal
from .audit import Audit


@dataclass(frozen=True)
class RecoveryAssessment:
    status:str
    reason:str


def assess_recovery(policy,distribution,journal_path,audit,read_checkpoint,*,
                    acknowledge_interruption=False,clock=monotonic):
    if (type(policy) is not PolicyWatch or type(distribution) is not DistributionWatch
            or type(audit) is not Audit or not callable(read_checkpoint)
            or type(acknowledge_interruption) is not bool or not callable(clock)):
        raise ValueError('invalid recovery assessment configuration')
    def tick():
        value=clock()
        if type(value) not in (int,float) or not isfinite(value) or value<0:
            raise ValueError('uncertain recovery timing')
        return value
    def integrity():
        p=policy.poll()
        d=distribution.poll()
        if type(p) is not PolicyObservation or p.current!='matched':
            return 'policy_not_verified'
        if type(d) is not DistributionObservation or d.current!='matched':
            return 'distribution_not_verified'
        return None
    try:
        started=tick()
        initial=read_checkpoint()
        evidence=verify_journal(journal_path,audit,read_checkpoint)
        if evidence not in ('complete','incomplete') or read_checkpoint()!=initial:
            return RecoveryAssessment('blocked','evidence_uncertain')
        reason=integrity()
        if reason is not None:
            return RecoveryAssessment('blocked',reason)
        second=tick()
        if not 0<=second-started<30:
            return RecoveryAssessment('blocked','timing_uncertain')
        # Refuse changing evidence rather than silently adopting another tail.
        if verify_journal(journal_path,audit,read_checkpoint)!=evidence or read_checkpoint()!=initial:
            return RecoveryAssessment('blocked','evidence_changed')
        reason=integrity()
        if reason is not None:
            return RecoveryAssessment('blocked',reason)
        if verify_journal(journal_path,audit,read_checkpoint)!=evidence or read_checkpoint()!=initial:
            return RecoveryAssessment('blocked','evidence_changed')
        ended=tick()
        if not started<=second<=ended or ended-started>=30:
            return RecoveryAssessment('blocked','timing_uncertain')
        if read_checkpoint()!=initial:
            return RecoveryAssessment('blocked','evidence_changed')
        if not acknowledge_interruption:
            return RecoveryAssessment('review_required','operator_acknowledgement_required')
        return RecoveryAssessment('review_ready','verified_offline_inputs')
    except Exception:
        return RecoveryAssessment('blocked','unavailable_or_invalid')
