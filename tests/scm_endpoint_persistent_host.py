"""Disposable native SCM fixture: no secret material is printed or exported."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys


def main():
    if sys.platform!='win32' or len(sys.argv)!=5:
        return 2
    mode,name,sid,raw=sys.argv[1:]
    if mode not in ('provision','service','verify','prepare_missing','restore') or not re.fullmatch(r'BastionScmLab[0-9a-f]{32}',name):
        return 2
    here=Path(__file__).resolve().parent
    data=Path(raw)
    if (data.resolve(strict=True)!=data or data!=here/'data'
            or here.parent!=Path(os.environ['ProgramData']).resolve(strict=True)
            or not here.name.startswith('BastionScmLab-')):
        return 2
    sys.path.insert(0,str(here/'packages'))
    from bastion.windows_endpoint_profile import _require_service_identity
    from bastion.windows_endpoint_state import provision,open_state
    from bastion.windows_endpoint_host import run_persistent_scm
    from bastion.endpoint_review import EndpointReport
    from bastion.windows_scm import run_scm
    state,secret=data/'state',data/'secrets'
    asset='lab'
    args=(state,secret,sid,name,asset)
    blob=secret/'endpoint.dpapi'
    saved=secret/'saved.dpapi'
    marker=data/'seed.json'
    def digest():
        return hashlib.sha256(blob.read_bytes()).hexdigest()

    def verify():
        reference=json.loads(marker.read_text(encoding='ascii'))
        if digest()!=reference['blob']:
            return False
        with open_state(*args) as (journal,_):
            checkpoint=(1,bytes.fromhex(reference['prefix']))
            head=journal._audit.verify(checkpoint)
            return head[0]>=1 and journal.latest().sequence==head[0]

    if mode=='service':
        count=0
        def report(result):
            nonlocal count
            count+=1
            if count>100:
                return False
            with (data/'reports.txt').open('a',encoding='ascii') as out:
                auth=result.authentication
                out.write(f'{result.visibility} {auth.visibility} {result.evidence}\n')
            return True
        return run_persistent_scm(name,*args[:2],sid,asset,report,
                                  review_interval=2,process_interval=.2)

    def admit():
        _require_service_identity(sid)
        if mode=='provision':
            provision(*args)
            with open_state(*args) as (journal,_):
                entry=journal.record(EndpointReport('limited','urgent_review',triage='urgent_review'))
                if entry.sequence!=1:
                    return False
                checkpoint,_=journal._latest()
                marker.write_text(json.dumps({'blob':digest(),'prefix':checkpoint[1].hex()}),encoding='ascii')
            return verify()
        if mode=='prepare_missing':
            if not verify():
                return False
            blob.rename(saved)
            return not blob.exists()
        if mode=='restore':
            if blob.exists() or not saved.is_file():
                return False
            # Explicit restoration of the synthetic fixture, never service repair.
            saved.rename(blob)
            return verify()
        return verify()
    return run_scm(name,admit,lambda:True)


if __name__=='__main__':
    raise SystemExit(main())
