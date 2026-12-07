"""Paired lab benchmark against exact parent journal implementation."""
import json
import statistics
import subprocess
import tempfile
import time
import types
from pathlib import Path
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal, DuplicateContextClaim
from bastion.context_review import ContextClaim, sign_context
from bastion.correlation import Event

BASE='6d0052ec43eec62c12faefe843d0fc7b97070515'
N=512


def baseline():
    source=subprocess.check_output(['git','show',BASE+':bastion/context_journal.py'])
    module=types.ModuleType('bastion._v59_baseline')
    module.__package__='bastion'
    exec(compile(source,'v59-baseline','exec'),module.__dict__)
    return module


def run(cls,duplicate):
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        stream='context-journal-witnessed-rotating'
        a=CheckpointStore(root/'primary',b'a'*32,instance='lab',stream=stream,initialize=True)
        w=CheckpointStore(root/'witness',b'w'*32,instance='lab',stream=stream,initialize=True)
        j=cls(root/'journal',b'j'*32,a,witness=w,rotation_keys=(b'e'*32,b'f'*32),initialize=True)
        event=Event('api','synthetic','access_denied')
        claims=[ContextClaim('ops','lab','ref-'+str(i),event,'id-'+str(i),100,110,'maintenance') for i in range(N)]
        signed=[(c,sign_context(c,b'm'*32)) for c in claims]
        times=[]
        scan=[]
        original=j._scan
        def timed(*args,**kw):
            start=time.perf_counter()
            try: return original(*args,**kw)
            finally: scan.append(time.perf_counter()-start)
        j._scan=timed
        cpu=time.process_time()
        for c,tag in signed:
            start=time.perf_counter()
            cp=j.record(c,tag,'review')
            times.append(time.perf_counter()-start)
        cpu=time.process_time()-cpu
        if len(scan)!=N or cp[0]!=N or a.read()!=cp or w.read()!=cp:
            raise RuntimeError('benchmark checkpoint mismatch')
        scan_total=sum(scan)
        data=j.records()
        if len(data)!=N or any(json.loads(row)!=['bastion-context-record-v1',c.payload().decode('ascii'),tag.hex(),'review'] for row,(c,tag) in zip(data,signed)):
            raise RuntimeError('record mismatch')
        try: j.record(*signed[0],'review')
        except duplicate: pass
        else: raise RuntimeError('duplicate accepted')
        if j.verify()!=cp: raise RuntimeError('duplicate changed checkpoint')
        return dict(records=N,append_s=round(sum(times),6),scan_s=round(scan_total,6),cpu_s=round(cpu,6),
                    last_128_median_ms=round(statistics.median(times[-128:])*1000,4))


if __name__=='__main__':
    old=baseline()
    for repeat in range(2):
        modes=[('baseline',old.ContextJournal,old.DuplicateContextClaim),('candidate',ContextJournal,DuplicateContextClaim)]
        if repeat: modes.reverse()
        for name,cls,duplicate in modes:
            result=run(cls,duplicate)
            print('V60_SAMPLE '+json.dumps(dict(result,mode=name,repeat=repeat+1),sort_keys=True),flush=True)
