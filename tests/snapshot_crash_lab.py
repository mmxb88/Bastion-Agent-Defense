"""Owned child only: deterministic SQLite publication interruption fixture."""
import sys
from pathlib import Path
from threading import Event as Wait
from bastion.checkpoint_store import CheckpointStore
from bastion.correlation import Event
from bastion.horizon import Horizon
from bastion.snapshot_store import SnapshotStore


def main():
    root=Path(sys.argv[1])
    phase=sys.argv[2]
    if phase not in ('data_precommit','data_committed','anchor_precommit','anchor_committed'):
        raise ValueError('invalid fixture phase')
    anchor=CheckpointStore(root/'anchor',b'a'*32,instance='lab',stream='horizon')
    def pause():
        print('READY '+phase,flush=True)
        Wait().wait()

    def advance(old,new):
        if phase=='data_committed':
            pause()
        result=anchor.advance(old,new)
        if result is True and phase=='anchor_committed':
            pause()
        return result

    store=SnapshotStore(root/'history',b'k'*32,instance='lab',
                        read_anchor=anchor.read,advance_anchor=advance)
    h=Horizon(clock=lambda:1)
    if anchor.read()[0]:
        store.prepare(h,wall_clock=lambda:10001)
    h.observe(Event('api','alice','access_denied'))

    def instrument(component):
        original=component._connect
        def connect():
            db=original()
            def trace(sql):
                if sql.strip().upper()=='COMMIT':
                    pause()
            db.set_trace_callback(trace)
            return db
        component._connect=connect

    if phase=='data_precommit':
        instrument(store)
    if phase=='anchor_precommit':
        instrument(anchor)
    store.publish(h,wall_clock=lambda:10001)
    raise RuntimeError('fixture did not reach pause')


if __name__=='__main__':
    main()
