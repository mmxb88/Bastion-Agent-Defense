"""Disposable CI probe; no product mutation and no secret contents read."""
import json
import os
from pathlib import Path
import re
import sys
from time import monotonic,sleep


def main():
    if sys.platform!='win32' or len(sys.argv)!=4:
        return 2
    name,sid,expected=sys.argv[1:]
    if not re.fullmatch(r'BastionScmLab[0-9a-f]{32}',name) or expected not in ('running','running_protected','running_critical','running_critical_restored','running_critical_deleted','not_installed','stopped_fault','not_installed_fault','stopped_policy_fault','not_installed_policy_fault'):
        return 2
    here=Path(__file__).resolve().parent
    if not here.name.startswith('BastionScmLab-') or here.parent!=Path(os.environ['ProgramData']).resolve(strict=True):
        return 2
    root=here.parent/'BastionEndpoint'
    sys.path.insert(0,str(root/'code'/'packages'))
    sys.path.insert(0,str(here))
    from scm_status_operator_host import denied
    from bastion.windows_endpoint_profile import _require_service_identity
    from bastion.windows_endpoint_observer import read_status,query_service
    from bastion.windows_endpoint_gui import presentation
    from bastion.windows_endpoint_observer import observe
    from bastion.windows_scm import run_scm
    def admit():
        _require_service_identity(sid)
        status=root/'data'/'status'
        # Only the explicitly authorized operator reads product status.
        # Wait for the next periodic observation after fixture changes.
        restored=expected=='running_critical_restored'
        deleted=expected=='running_critical_deleted'
        if restored or deleted:
            deadline=monotonic()+45
            while monotonic()<deadline:
                result=read_status(status)
                state=dict(result.sensors or ()).get('protected_files')
                if state==('matched' if restored else 'review'):
                    break
                sleep(.25)
            else:
                return False
        else:
            result=read_status(status)
        fault=expected.endswith('_fault')
        protected=expected in ('running_protected','running_critical','running_critical_deleted')
        critical=expected in ('running_critical','running_critical_deleted')
        policy_fault=expected.endswith('_policy_fault')
        if critical or restored:
            # Synthetic lab receipt outside the product tree. Never export
            # paths, credentials, raw events or protected file contents.
            history=result.history or ()
            receipt=dict(priority=result.priority,triage=result.triage,
                         visibility=result.visibility,evidence=result.evidence,
                         sensor=dict(result.sensors or ()).get('protected_files'),
                         head=history[-1].sequence if history else 0,
                         urgent=[a.sequence for a in history if a.priority=='urgent_review' and a.categories&512])
            with (here/'receipts'/(expected+'.json')).open('x',encoding='ascii') as out:
                json.dump(receipt,out)
        if result.observed is None or result.visibility not in (('degraded',) if fault else ('limited','healthy')):
            return False
        if fault and (result.priority!='urgent_review' or result.evidence not in ('retained','unchanged') or not result.history or result.history[-1].priority!='urgent_review'):
            return False
        if protected and (result.priority not in ('review','urgent_review') or not result.history or not result.history[-1].categories&512):
            return False
        if critical and (result.priority!='urgent_review' or result.triage!='urgent_review'
                or result.evidence not in ('retained','unchanged') or result.history[-1].priority!='urgent_review'):
            return False
        if critical or restored:
            retained=[a for a in result.history or () if a.priority=='urgent_review' and a.categories&512]
            if not retained:
                return False
        if protected and dict(result.sensors or ()).get('protected_files')!='review':
            return False
        if policy_fault and (result.history[-1].categories&768!=768 or
                dict(result.sensors or ()).get('protected_files')!='unavailable' or
                dict(result.sensors or ()).get('integrity')!='matched'):
            return False
        if query_service().state!=('running' if protected or restored else expected.removesuffix('_policy_fault').removesuffix('_fault')):
            return False
        fields=presentation(observe(status))
        if fields['visibility']=='Unavailable':
            return False
        if not (root/'code'/'endpoint_dashboard.py').read_bytes():
            return False
        for path in (root/'code'/'endpoint_dashboard.py',status/'status.json'):
            if not all(denied(path,mask) for mask in (0x40000000,0x10000,0x40000,0x80000)):
                return False
        if not denied(root/'data',0x40,flags=0x02000000):
            return False
        if not denied(status,0x40,flags=0x02000000):
            return False
        policy=root/'protected-policy.json'
        if (protected or restored) and not all(denied(policy,mask) for mask in (0x80000000,0x40000000,0x10000)):
            return False
        return all(denied(p,0x80000000) for p in (
            root/'installation.json',root/'code.manifest.json',root/'data'/'keys'/'endpoint.dpapi',
            root/'data'/'state'/'audit.db',root/'data'/'state'/'primary.db',
            root/'data'/'state'/'witness.db',root/'data'/'state'/'lock',
            root/'data'/'state'/'persistence.json',root/'data'/'state'/'persistence-primary.db',
            root/'data'/'state'/'persistence-witness.db'))
    return run_scm(name,admit,lambda:True)


if __name__=='__main__':
    raise SystemExit(main())
