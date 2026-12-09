import threading
import time
import unittest
from bastion.observation_workers import ObservationWorkers


class ObservationWorkerTests(unittest.TestCase):
    def wait_ready(self,workers,key,now):
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            status,result=workers.poll(key,now)
            if status!='pending':
                return status,result
            time.sleep(.005)
        self.fail('worker did not publish')

    def test_blocked_service_does_not_delay_integrity(self):
        workers=ObservationWorkers()
        gate=threading.Event()
        self.addCleanup(gate.set)
        self.assertTrue(workers.start('service',lambda:gate.wait(3),(),0,5))
        self.assertTrue(workers.start('policy',lambda:'changed',(),0,5))
        self.assertEqual(self.wait_ready(workers,'policy',1),('ready','changed'))
        self.assertEqual(workers.poll('service',1),('pending',None))
        self.assertEqual(workers.poll('service',5),('unavailable',None))
        for i in range(100):
            self.assertFalse(workers.start('service',lambda:'replacement',(),6,5))

    def test_late_result_never_crosses_generation(self):
        workers=ObservationWorkers()
        gate=threading.Event()
        self.addCleanup(gate.set)
        self.assertTrue(workers.start('distribution',lambda:(gate.wait(3),'old')[1],(),0,10))
        self.assertEqual(workers.poll('distribution',10),('unavailable',None))
        gate.set()
        deadline=time.monotonic()+3
        while not workers.start('distribution',lambda:'new',(),11,10):
            self.assertLess(time.monotonic(),deadline)
            time.sleep(.005)
        self.assertEqual(self.wait_ready(workers,'distribution',12),('ready','new'))
        self.assertEqual(workers.poll('distribution',12),('unavailable',None))

    def test_exceptions_and_invalid_clock_are_not_success(self):
        workers=ObservationWorkers()
        def failed():
            raise OSError('fixture')
        self.assertTrue(workers.start('policy',failed,(),10,5))
        self.assertEqual(self.wait_ready(workers,'policy',11),('unavailable',None))
        self.assertTrue(workers.start('service',lambda:'old',(),10,5))
        self.assertEqual(workers.poll('service',9),('unavailable',None))

    def test_only_three_source_slots(self):
        workers=ObservationWorkers()
        gate=threading.Event()
        self.addCleanup(gate.set)
        for key in workers.KEYS:
            self.assertTrue(workers.start(key,lambda:gate.wait(3),(),0,5))
        with self.assertRaises(ValueError):
            workers.start('extra',lambda:None,(),0,5)
        self.assertEqual(len(workers._jobs),3)
