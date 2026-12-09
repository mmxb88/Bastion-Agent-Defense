"""Opt-in observer journal. No elevation, service control or authenticated evidence.

Run as a separate ordinary operator process. The caller chooses a trusted,
private output directory outside the endpoint data tree. Each session creates
a new file. No automatic recovery, restart, upload or deletion is performed.
"""
import argparse
from dataclasses import asdict
import json
from math import isfinite
import os
from pathlib import Path
import sys
from time import monotonic, sleep, time
from .observation_continuity import ContinuityTracker
from .continuity_anchor import ContinuityAnchor, MAX_SAMPLES as _MAX_ANCHORED
from .windows_endpoint_observer import observe
from .policy_watch import PolicyWatch
from .distribution_watch import DistributionWatch
from .defense_cooccurrence import correlate,DefenseEpisode

_MAX_SAMPLES=86400


def monitor(root, output, *, samples=720, interval=5, source=observe,
            elapsed=monotonic, wall=time, pause=sleep, anchor=None, policy_watch=None, distribution_watch=None, cycle_clock=monotonic):
    if (type(samples) is not int or not 1<=samples<=_MAX_SAMPLES
            or type(interval) not in (int,float) or not isfinite(interval)
            or not 1<=interval<=10):
        raise ValueError('invalid finite monitoring session')
    if anchor is not None and (type(anchor) is not ContinuityAnchor or samples>_MAX_ANCHORED):
        raise ValueError('invalid bounded authenticated journal session')
    if policy_watch is not None and type(policy_watch) is not PolicyWatch:
        raise ValueError('invalid independent policy watch')
    if distribution_watch is not None and type(distribution_watch) is not DistributionWatch:
        raise ValueError('invalid independent distribution watch')
    root,output=Path(root),Path(output)
    if (not root.is_absolute() or not output.is_absolute()
            or root.resolve(strict=False)!=root
            or output.suffix.lower()!='.jsonl' or ':' in output.name
            or output.parent.resolve(strict=True)!=output.parent
            or output==root or root in output.parents
            or root.parent in output.parents):
        raise ValueError('new journal in an independent trusted directory required')
    if not callable(cycle_clock):
        raise ValueError('invalid cycle clock')
    tracker=ContinuityTracker()
    episode=DefenseEpisode()
    def cycle_tick():
        try:
            return cycle_clock()
        except Exception:
            return None
    # Exclusive creation: a previous session is never overwritten.
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0)
    with os.fdopen(os.open(output,flags,0o600),'wb') as stream:
        def write(row):
            line=(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
            if anchor is not None:
                anchor.record(line)
        write({'schema':1,'kind':'session_start','scope':('anchored_observer_bytes' if anchor is not None else 'unauthenticated_operator_observation'),
               'continuous_coverage':False,'sample_limit':samples,'interval_seconds':interval})
        count=0
        try:
            for index in range(1,samples+1):
                started=cycle_tick()
                try:
                    result=source(root)
                except Exception:
                    result=None
                policy=policy_watch.poll() if policy_watch is not None else None
                distribution=distribution_watch.poll() if distribution_watch is not None else None
                try:
                    tick=elapsed()
                except Exception:
                    tick=None
                state=tracker.update(result,tick)
                try:
                    stamp=wall()
                    stamp=int(stamp) if type(stamp) in (int,float) and isfinite(stamp) and 0<=stamp<2**53 else None
                except Exception:
                    stamp=None
                row={'kind':'sample','sample':index,'observed_unix':stamp,**asdict(state)}
                if policy is not None:
                    row['policy_integrity']=policy.current
                    row['last_policy_fault']=policy.last_fault
                if distribution is not None:
                    row['distribution_integrity']=distribution.current
                    row['last_distribution_fault']=distribution.last_fault
                if policy_watch is not None or distribution_watch is not None:
                    combined=correlate(state,policy,distribution,started,cycle_tick())
                    row['defense_cooccurrence']=combined.status
                    row['defense_sources']=combined.signals
                    row['defense_notification']=episode.update(combined)
                write(row)
                count=index
                if index<samples:
                    pause(interval)
        except KeyboardInterrupt:
            write({'kind':'session_end','reason':'operator_stop','samples':count})
            return count
        write({'kind':'session_end','reason':'sample_limit','samples':count})
        return count


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion independent read-only observation journal (not signed evidence)')
    parser.add_argument('--status-root',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--policy-path',type=Path)
    parser.add_argument('--policy-sha256')
    parser.add_argument('--samples',type=int,default=720)
    parser.add_argument('--interval',type=float,default=5)
    args=parser.parse_args(argv)
    if sys.platform!='win32':
        print('Native Windows required.',file=sys.stderr)
        return 2
    try:
        if (args.policy_path is None)!=(args.policy_sha256 is None):
            raise ValueError('policy path and independent digest must be supplied together')
        watch=PolicyWatch(args.policy_path,args.policy_sha256) if args.policy_path is not None else None
        monitor(args.status_root,args.output,samples=args.samples,interval=args.interval,policy_watch=watch)
    except (OSError,ValueError,RuntimeError):
        print('Continuity journal refused or unavailable; do not infer protection.',file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
