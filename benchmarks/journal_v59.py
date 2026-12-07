"""Measure anchored encrypted journal scaling in a bounded temporary lab.

Trusted journal calls with synthetic signed claims; no HTTP or external targets.
"""
import cProfile
import json
import math
import platform
import pstats
import resource
import statistics
import tempfile
import time
from pathlib import Path
from bastion.checkpoint_store import CheckpointStore
from bastion.context_journal import ContextJournal, DuplicateContextClaim
from bastion.context_review import ContextClaim, sign_context
from bastion.correlation import Event

SIZES=(64,256,512,1024)
STREAM='context-journal-witnessed-rotating'
KEYS=(b'e'*32,b'f'*32)


def summarize(samples):
    ordered=sorted(samples)
    return dict(n=len(ordered),p50_ms=round(statistics.median(ordered)*1000,4),
                p95_ms=round(ordered[math.ceil(len(ordered)*.95)-1]*1000,4),
                total_s=round(sum(ordered),6))


def run():
    with tempfile.TemporaryDirectory(prefix='bastion-v59-') as tmp:
        root=Path(tmp)
        def open_journal(initialize=False):
            a=CheckpointStore(root/'primary',b'a'*32,instance='lab',stream=STREAM,initialize=initialize)
            w=CheckpointStore(root/'witness',b'w'*32,instance='lab',stream=STREAM,initialize=initialize)
            return ContextJournal(root/'journal',b'j'*32,a,witness=w,rotation_keys=KEYS,
                                  capacity=2048,initialize=initialize)
        journal=open_journal(True)
        event=Event('api','synthetic-operator','access_denied')
        def claim(i):
            c=ContextClaim('ops','lab','event-'+str(i),event,'claim-'+str(i),100,110,'maintenance')
            return c,sign_context(c,b'm'*32)
        scan_times=[]
        advance_times=[]
        original_scan=journal._scan
        original_advance=journal._checkpoint.advance

        def timed_scan(*args,**kwargs):
            start=time.perf_counter()
            try:
                return original_scan(*args,**kwargs)
            finally:
                scan_times.append(time.perf_counter()-start)

        def timed_advance(*args,**kwargs):
            start=time.perf_counter()
            try:
                return original_advance(*args,**kwargs)
            finally:
                advance_times.append(time.perf_counter()-start)

        # Transparent timing wrappers; no verification or commit is omitted.
        journal._scan=timed_scan
        journal._checkpoint.advance=timed_advance
        previous=0
        for size in SIZES:
            append=[]
            scan_times.clear()
            advance_times.clear()
            cpu=time.process_time()
            for i in range(previous,size):
                c,tag=claim(i)
                start=time.perf_counter()
                cp=journal.record(c,tag,'review')
                append.append(time.perf_counter()-start)
                if cp[0]!=i+1:
                    raise RuntimeError('unexpected sequence')
            cpu_elapsed=time.process_time()-cpu
            if len(scan_times)!=len(append) or len(advance_times)!=len(append):
                raise RuntimeError('missing timing')
            verify_times=[]
            scan_summary=summarize(scan_times)
            advance_summary=summarize(advance_times)
            for _ in range(5):
                start=time.perf_counter()
                check=journal.verify()
                verify_times.append(time.perf_counter()-start)
                if check!=cp:
                    raise RuntimeError('verification mismatch')
            if journal._witness.read()!=cp or journal._anchor.read()!=cp:
                raise RuntimeError('checkpoint mismatch')
            print('V59_SAMPLE '+json.dumps(dict(history=size,from_history=previous,
                  append=summarize(append),scan=scan_summary,advance=advance_summary,
                  verify=summarize(verify_times),append_cpu_s=round(cpu_elapsed,6),
                  database_bytes=(root/'journal').stat().st_size),sort_keys=True),flush=True)
            previous=size
        # Profile separately to avoid instrumenting the measured append runs.
        prof=cProfile.Profile()
        prof.enable()
        journal.verify()
        prof.disable()
        stats=pstats.Stats(prof)
        selected=[]
        for (filename,line,name),(primitive,calls,self_s,cumulative_s,_) in stats.stats.items():
            if filename.endswith(('context_journal.py','context_cipher.py','checkpoint_store.py','witness.py')):
                if name in ('_scan','_tag','_nonce','decrypt','_aad','_read','read','verify'):
                    selected.append(dict(file=Path(filename).name,line=line,function=name,
                                        calls=calls,self_s=round(self_s,6),cumulative_s=round(cumulative_s,6)))
        print('V59_PROFILE '+json.dumps(dict(total_s=round(stats.total_tt,6),
               functions=sorted(selected,key=lambda x:-x['cumulative_s'])),sort_keys=True),flush=True)
        reopened=open_journal()
        records=reopened.records()
        if len(records)!=SIZES[-1] or reopened.verify()!=cp:
            raise RuntimeError('reopen failed')
        for i,payload in enumerate(records):
            c,tag=claim(i)
            if json.loads(payload)!=['bastion-context-record-v1',c.payload().decode('ascii'),tag.hex(),'review']:
                raise RuntimeError('record mismatch')
        c,tag=claim(0)
        try:
            reopened.record(c,tag,'review')
        except DuplicateContextClaim:
            pass
        else:
            raise RuntimeError('duplicate accepted')
        if reopened.verify()!=cp:
            raise RuntimeError('duplicate changed checkpoint')
        print('V59_ENV '+json.dumps(dict(python=platform.python_version(),platform=platform.platform(),
               peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
               records=len(records),duplicate_rejected=True,checkpoints_match=True,
               repetitions=1,verify_repetitions=5),sort_keys=True),flush=True)


if __name__=='__main__':
    run()
