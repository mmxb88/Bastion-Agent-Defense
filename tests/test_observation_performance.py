"""Controlled scheduler measurements, not a production endpoint benchmark."""
import gc
import json
import statistics
import threading
import time
import tracemalloc
import unittest
from bastion.observation_workers import ObservationWorkers


class ObservationPerformanceTests(unittest.TestCase):
    def test_controlled_io_latency(self):
        delays=(.12,.08,.04)
        def read(delay):
            time.sleep(delay)
            return 'fixture'
        serial=[]
        parallel=[]
        for _ in range(5):
            start=time.perf_counter()
            for delay in delays:
                self.assertEqual(read(delay),'fixture')
            serial.append(time.perf_counter()-start)
            workers=ObservationWorkers()
            start=time.perf_counter()
            for key,delay in zip(workers.KEYS,delays):
                self.assertTrue(workers.start(key,read,(delay,),start,5))
            pending=set(workers.KEYS)
            deadline=start+5
            while pending:
                now=time.perf_counter()
                self.assertLess(now,deadline)
                for key in tuple(pending):
                    status,result=workers.poll(key,now)
                    if status!='pending':
                        self.assertEqual((status,result),('ready','fixture'))
                        pending.remove(key)
                if pending:
                    time.sleep(.002)
            parallel.append(time.perf_counter()-start)
        a,b=statistics.median(serial),statistics.median(parallel)
        print('V100_IO_BENCHMARK='+json.dumps(dict(rounds=5,serial_median_ms=round(a*1000,2),
            parallel_median_ms=round(b*1000,2),speedup=round(a/b,3))),flush=True)

    def test_blocked_slots_stress(self):
        workers=ObservationWorkers()
        gate=threading.Event()
        self.addCleanup(gate.set)
        def blocked():
            gate.wait(10)
            return 'discarded'
        for key in workers.KEYS:
            self.assertTrue(workers.start(key,blocked,(),0,5))
            self.assertEqual(workers.poll(key,5),('unavailable',None))
        tracemalloc.start()
        try:
            gc.collect()
            before=tracemalloc.get_traced_memory()[0]
            start=time.perf_counter()
            refused=0
            for i in range(1000):
                for key in workers.KEYS:
                    refused+=not workers.start(key,blocked,(),6,5)
            elapsed=time.perf_counter()-start
            gc.collect()
            current,peak=tracemalloc.get_traced_memory()
            self.assertEqual(refused,3000)
            self.assertEqual(len(workers._jobs),3)
            self.assertEqual(sum(job[0].is_alive() for job in workers._jobs.values()),3)
            print('V100_SLOT_STRESS='+json.dumps(dict(refused=refused,slots=3,
                elapsed_ms=round(elapsed*1000,2),retained_python_bytes=current-before,
                peak_python_bytes=peak)),flush=True)
        finally:
            tracemalloc.stop()
            gate.set()
            for job in workers._jobs.values():
                job[0].join(3)
