"""Authenticated offline Horizon snapshots; trusted provisioning only."""
from collections import Counter, deque
import json
import math
from time import time
from .correlation import Event, KINDS
from .containment import _identifier
from .horizon import Horizon
from .integrity import seal, verify


def _number(value):
    return type(value) in (int,float) and -2**53 < value < 2**53 and math.isfinite(value)


def _config(h):
    return [h._window,h._span,h._minimum,h._capacity,h._actor_limit,h._asset_limit,h._distributed]


def snapshot(horizon,key,*,instance,generation,wall_clock=time):
    if type(horizon) is not Horizon:
        raise ValueError('invalid horizon')
    with horizon._lock:
        now,wall=horizon._clock(),wall_clock()
        if not _number(now) or not _number(wall) or wall<0 or now<horizon._last:
            raise ValueError('invalid clock')
        rows=[[now-at,e.asset,e.actor,e.kind] for at,e in horizon._events
              if now-at<horizon._window]
        if any(not _number(row[0]) or row[0]<0 for row in rows):
            raise ValueError('invalid event age')
        data=json.dumps(['bastion-horizon-v1',_config(horizon),wall,rows],
                        ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
        checkpoint=seal(data,key,instance=instance,purpose='offline_snapshot',generation=generation)
        horizon._last=now
        return data,checkpoint


def restore(horizon,data,checkpoint,key,*,instance,expected_generation,wall_clock=time):
    """Restore a fresh, unpublished horizon only; never mutate on failure."""
    if type(horizon) is not Horizon:
        raise ValueError('invalid horizon')
    if not verify(data,checkpoint,key,instance=instance,purpose='offline_snapshot',
                  expected_generation=expected_generation):
        raise ValueError('snapshot authentication failed')
    with horizon._lock:
        if horizon._last!=float('-inf') or horizon._events or horizon._actors or horizon._assets:
            raise ValueError('restore requires unused horizon')
        now,wall=horizon._clock(),wall_clock()
        if not _number(now) or not _number(wall) or wall<0:
            raise ValueError('invalid clock')
        obj=json.loads(data)
        if type(obj) is not list or len(obj)!=4 or obj[0]!='bastion-horizon-v1':
            raise ValueError('invalid snapshot format')
        _,cfg,saved,rows=obj
        if (type(cfg) is not list or len(cfg)!=7 or
            any(type(a) is not type(b) or a!=b for a,b in zip(cfg,_config(horizon)))):
            raise ValueError('snapshot configuration mismatch')
        if not _number(saved) or saved<0 or wall<saved:
            raise ValueError('wall clock rollback')
        if type(rows) is not list or len(rows)>horizon._capacity:
            raise ValueError('snapshot capacity')
        downtime=wall-saved
        previous=float('inf')
        actor_counts,asset_counts=Counter(),Counter()
        entries,actors,assets=deque(),{},{}
        for row in rows:
            if type(row) is not list or len(row)!=4:
                raise ValueError('invalid row')
            age,asset,actor,kind=row
            if not _number(age) or not 0<=age<horizon._window or age>previous:
                raise ValueError('invalid age order')
            previous=age
            if not _identifier(asset) or not _identifier(actor) or type(kind) is not str or kind not in KINDS:
                raise ValueError('invalid event')
            actor_counts[actor]+=1
            asset_counts[asset]+=1
            if actor_counts[actor]>horizon._actor_limit or asset_counts[asset]>horizon._asset_limit:
                raise ValueError('snapshot quota')
            age+=downtime
            if age>=horizon._window:
                continue
            entry=(now-age,Event(asset,actor,kind))
            if not _number(entry[0]):
                raise ValueError('invalid restored timestamp')
            entries.append(entry)
            actors.setdefault(actor,deque()).append(entry)
            assets.setdefault(asset,deque()).append(entry)
        horizon._events,horizon._actors,horizon._assets=entries,actors,assets
        horizon._last=now
        return len(entries)
