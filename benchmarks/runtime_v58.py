"""Bounded loopback lab benchmark, not a production or adversarial test.

Run with PYTHONPATH=.:tests after installing the optional context dependency.
"""
import json
import math
import platform
import resource
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from bastion.context_review import ContextClaim, sign_context
from bastion.containment import Scope
from bastion.horizon import Horizon
from bastion.integrity import seal
from test_signed_context import SignedContextTests

REQUESTS=128
CLIENTS=4
REPEATS=3


def summary(samples,wall,cpu):
    ordered=sorted(samples)
    return dict(n=len(samples),p50_ms=round(statistics.median(ordered)*1000,4),
                p95_ms=round(ordered[math.ceil(len(ordered)*.95)-1]*1000,4),
                max_ms=round(ordered[-1]*1000,4),wall_s=round(wall,6),
                cpu_s=round(cpu,6),per_second=round(len(samples)/wall,2))


def timed_calls(function,items):
    wall,cpu=time.perf_counter(),time.process_time()
    samples=[]
    for item in items:
        start=time.perf_counter()
        function(item)
        samples.append(time.perf_counter()-start)
    return summary(samples,time.perf_counter()-wall,time.process_time()-cpu)


def run(mode):
    f=SignedContextTests()
    f.setUp()
    try:
        f.signed(capacity=128,retention=300,verifier_capacity=256)
        cfg=json.loads(f.data)
        cfg.update(per_peer=512,global_limit=512,per_actor=256,max_inflight=16)
        cfg['runtime'].update(capacity=256,per_actor=128,per_asset=256,queue_capacity=256,backup_interval=60)
        if mode=='without_context':
            cfg['schema']=5
            del cfg['context']
        f.data=json.dumps(cfg).encode()
        f.cp=seal(f.data,f.key,instance='lab',purpose='config',generation=1)
        opts=f.options(horizon=Horizon(capacity=256,per_actor=128,per_asset=256,distributed_actors=3,
                                      clock=lambda:f.now),queue_capacity=256,backup_interval=60,
                       context_capacity=128,context_retention=300)
        if mode=='without_context':
            opts.update(context_verifier=None,context_journal=None)
        r=f.start(**opts)
        f.listen(r)
        f.until(lambda:r.health().backup.status=='healthy')
        if f.backend.approve(Scope('api','alice'),30,approval_id='benchmark').status!='contained':
            raise RuntimeError('containment setup failed')
        def request(i):
            actor='alice' if i%2 else 'bob'
            start=time.perf_counter()
            status,_=f.request(actor)
            return actor,status,time.perf_counter()-start
        wall,cpu=time.perf_counter(),time.process_time()
        with ThreadPoolExecutor(max_workers=CLIENTS) as pool:
            results=list(pool.map(request,range(REQUESTS)))
        elapsed,cpu_elapsed=time.perf_counter()-wall,time.process_time()-cpu
        counts={str(s):sum(x[1]==s for x in results) for s in set(x[1] for x in results)}
        if counts!={'200':64,'403':64} or any(s!=(403 if a=='alice' else 200) for a,s,_ in results):
            raise RuntimeError('unexpected HTTP decision: '+repr(counts))
        f.until(lambda:r._queue.snapshot()['completed']==64)
        sink=r._sink.snapshot()
        queue=r._queue.snapshot()
        if sink['observed']!=64 or sink['lost'] or queue['dropped'] or queue['worker_errors']:
            raise RuntimeError('telemetry loss')
        report=dict(mode=mode,http=summary([x[2] for x in results],elapsed,cpu_elapsed),
                    http_counts=counts,observed=sink['observed'],lost=sink['lost'],
                    dropped=queue['dropped'])
        if mode=='with_context':
            refs=r.context.references()
            if len(refs)!=64:
                raise RuntimeError('missing reference')
            def annotate(item):
                index,(ref,event,tier)=item
                now=int(time.time())
                claim=ContextClaim('ops','lab',ref,event,'lab-'+str(index),now,now+30,'maintenance')
                result=r.context.annotate(claim,sign_context(claim,b'm'*32))
                if result.status!='annotated' or result.tier!=tier:
                    raise RuntimeError('annotation failed: '+result.status)
            indexed=list(enumerate(refs))
            report['journal_first_32']=timed_calls(annotate,indexed[:32])
            report['journal_next_32']=timed_calls(annotate,indexed[32:])
            if f.j.verify()!=f.witness.read() or f.j.verify()[0]!=64:
                raise RuntimeError('journal checkpoint mismatch')
            def health(_):
                if not r.context.healthy():
                    raise RuntimeError('context health failed')
            report['journal_health_at_64']=timed_calls(health,range(10))
            report['journal_bytes']=Path(f.root/'context-evidence').stat().st_size
        h=r.health()
        if h.configuration!='healthy' or h.visibility.status!='healthy' or h.backup.status!='healthy' or h.context!=('healthy' if mode=='with_context' else 'disabled'):
            raise RuntimeError('unhealthy runtime')
        return report
    finally:
        if not f.doCleanups():
            raise RuntimeError('lab cleanup failed')


if __name__=='__main__':
    reports=[]
    for repeat in range(REPEATS):
        modes=('without_context','with_context') if repeat%2==0 else ('with_context','without_context')
        for mode in modes:
            result=run(mode)
            result['repeat']=repeat+1
            reports.append(result)
            print('V58_SAMPLE '+json.dumps(result,sort_keys=True),flush=True)
    print('V58_ENV '+json.dumps(dict(python=platform.python_version(),platform=platform.platform(),
          peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,requests=REQUESTS,
          clients=CLIENTS,repeats=REPEATS),sort_keys=True),flush=True)
