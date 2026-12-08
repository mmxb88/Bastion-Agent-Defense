"""Disposable, explicitly authorized Security-log read qualification only."""
import os
from pathlib import Path
import sys


def main():
    if sys.platform!='win32' or len(sys.argv)!=4:
        return 2
    name,sid,location=sys.argv[1:]
    if not name.startswith('BastionScmLab'):
        return 2
    root=Path(__file__).resolve().parent
    sys.path.insert(0,str(root/'packages'))
    from bastion.windows_endpoint_profile import build_review,_require_service_identity
    from bastion.endpoint_service import run_endpoint_scm
    from bastion.audit import Audit
    from bastion.checkpoint_store import CheckpointStore
    from bastion.endpoint_journal import EndpointJournal
    from bastion.telemetry import Collector
    from bastion.windows_security_log import read_authentication_snapshot
    _require_service_identity(sid)
    data=Path(location).resolve(strict=True)
    if data!=root/'data':
        return 2
    # Fixed laboratory keys, no real credentials.
    key=b'a'*32
    anchor=CheckpointStore(data/'anchor.db',b'b'*32,instance='lab',
                           stream='endpoint',initialize=True)
    audit=Audit(data/'audit.db',key,stream='endpoint')
    journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
    collectors={'sensor':Collector(key,frozenset({'lab'}),frozenset({'decoy_access'}))}
    review=build_review('lab',collectors,audience='lab',expected_sid=sid,
                        pid=os.getpid(),journal=journal,process_interval=.2)
    count=0
    sampled=False
    def deliver(report):
        nonlocal count,sampled
        count+=1
        if count>100:
            return False
        authentication=report.authentication
        with (data/'reports.txt').open('a',encoding='ascii') as out:
            out.write(f'{report.visibility} {authentication.visibility} {report.evidence}\n')
        if not sampled and report.visibility=='limited':
            snapshot=read_authentication_snapshot(limit=8)
            # Count only; never write event content, usernames, or addresses.
            with (data/'count.txt').open('w',encoding='ascii') as out:
                out.write(f'{snapshot.status} {len(snapshot.events)}\n')
            sampled=True
            if snapshot.status!='ok' or not 1<=len(snapshot.events)<=8:
                return False
        return True
    return run_endpoint_scm(name,review,deliver,interval=2,startup_timeout=30)


if __name__=='__main__':
    raise SystemExit(main())
