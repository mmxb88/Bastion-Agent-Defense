"""Disposable SCM fixture, never a production service or credential provider."""
import ctypes
import os
from pathlib import Path
import sys
from time import perf_counter


def main():
    if sys.platform!='win32' or len(sys.argv)!=4:
        return 2
    name,sid,data=sys.argv[1:]
    if not name.startswith('BastionScmLab'):
        return 2
    root=Path(__file__).resolve().parent
    sys.path.insert(0,str(root/'packages'))
    from bastion.windows_storage import current_sid
    from bastion.audit import Audit
    from bastion.checkpoint_store import CheckpointStore
    from bastion.endpoint_journal import EndpointJournal
    from bastion.endpoint_review import EndpointReview
    from bastion.endpoint_service import run_endpoint_scm
    from bastion.process_monitor import ProcessMonitor
    from bastion.windows_process_identity import inspect_identity
    from bastion.windows_process_sensor import inventory
    from bastion.telemetry import Collector,Envelope,sign
    from bastion.correlation import Event
    if current_sid()!=sid or not sid.startswith('S-1-5-80-') or ctypes.WinDLL('shell32').IsUserAnAdmin():
        return 2
    data=Path(data).resolve(strict=True)
    if data!=root/'data':
        return 2
    # Fixed synthetic laboratory keys, never production credentials.
    key=b'a'*32
    anchor=CheckpointStore(data/'anchor.db',b'b'*32,instance='lab',stream='endpoint',
                           initialize=True)
    audit=Audit(data/'audit.db',key,stream='endpoint')
    journal=EndpointJournal(audit,anchor.read,anchor.advance,asset='lab')
    identity=inspect_identity(os.getpid())
    monitor=ProcessMonitor(interval=.1,observation_clock=perf_counter,
        source=lambda:tuple(row for row in inventory() if row.pid==identity.pid))
    review=EndpointReview('lab',{'sensor':Collector(key,frozenset({'lab'}),
        frozenset({'decoy_access'}))},audience='lab',monitor=monitor,
        identity=identity,wall_clock=lambda:100,journal=journal)
    # No Security log privilege is granted: this fixture qualifies process
    # and TCP observation, not Security event log collection under SCM.
    injected=False
    count=0
    def deliver(report):
        nonlocal injected,count
        count+=1
        if count>300:
            return False
        with (data/'reports.txt').open('a',encoding='ascii') as out:
            out.write(f'{report.visibility} {report.priority} {report.evidence}\n')
        if not injected and report.visibility=='healthy':
            injected=True
            event=Envelope('sensor','lab','fixture-one',100,Event('lab','fixture','decoy_access'))
            return review.ingest(event,sign(event,key)).tier=='urgent_review'
        return True
    return run_endpoint_scm(name,review,deliver,interval=.5,startup_timeout=30)


if __name__=='__main__':
    raise SystemExit(main())
