"""Disposable native combined SCM + DPAPI + persistent-core qualification."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from test_native_scm_smoke import command
from scm_interrupt_probe import interrupt


@unittest.skipUnless(sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true'
                     and os.environ.get('BASTION_SCM_COMBINED') == '1',
                     'explicit disposable Windows CI opt-in required')
class CombinedScmTests(unittest.TestCase):
    def test_two_clean_core_cycles_under_virtual_identity(self):
        name = 'BastionScmLab' + uuid.uuid4().hex
        system = Path(os.environ['SystemRoot']) / 'System32'
        sc, acl = str(system / 'sc.exe'), str(system / 'icacls.exe')
        ids = re.findall(r'S-1-5-80-(?:\d+-){4}\d+', command(sc, 'showsid', name).stdout)
        self.assertEqual(len(set(ids)), 1)
        sid = ids[0]
        observer = 'BastionScmLab' + uuid.uuid4().hex
        observer_ids = re.findall(r'S-1-5-80-(?:\d+-){4}\d+', command(sc, 'showsid', observer).stdout)
        self.assertEqual(len(set(observer_ids)), 1)
        observer_sid = observer_ids[0]
        self.assertNotEqual(observer_sid, sid)
        stage = Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        self.assertTrue((stage / 'bastion' / 'windows_service_host.py').is_file())

        def query(subject=name):
            p = command(sc, 'query', subject, check=False)
            if p.returncode == 1060:
                return None
            if p.returncode:
                raise RuntimeError('SCM query failed')
            values = [re.search(r'(?m)^\s*' + key + r'\s*:\s*(\d+)', p.stdout)
                      for key in ('STATE', 'WIN32_EXIT_CODE', 'SERVICE_EXIT_CODE')]
            if not all(values):
                raise RuntimeError('SCM status unavailable')
            return tuple(int(v.group(1)) for v in values)

        def wait_for(target, subject=name):
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                current = query(subject)
                if current is None:
                    raise RuntimeError('test service missing')
                if current[0] == target:
                    return current
                if target == 4 and current[0] == 1:
                    raise RuntimeError(f'service refused startup: {current}')
                time.sleep(0.5)
            raise RuntimeError(f'SCM state {target} not reached')

        # The VM owns this synthetic fixture. Protected state is deliberately
        # not opened, re-ACL'd or deleted by the runner administrator.
        root = Path(tempfile.mkdtemp(prefix='BastionScmLab-', dir=os.environ['ProgramData'])).resolve()
        command(acl, str(root), '/inheritance:r', '/grant:r',
                '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
        data = root / 'data'
        data.mkdir()
        shutil.copytree(stage, root / 'packages')
        for filename in ('scm_combined_host.py', 'scm_combined_fixture.py', 'scm_combined_refusals.py',
                         'scm_independent_denial.py', 'scm_sidecar_ownership.py',
                         'scm_writer_contention.py', 'scm_missing_secret_fixture.py'):
            shutil.copyfile(Path(__file__).with_name(filename), root / filename)

        (root / 'probe-marker').write_bytes(b'Bastion SCM probe')

        def image(mode):
            return subprocess.list2cmdline([sys._base_executable, '-I', '-B',
                                           str(root / 'scm_combined_host.py'),
                                           mode, name, sid, str(data)])

        def cycle(mode):
            command(sc, 'config', name, 'binPath=', image(mode))
            command(sc, 'start', name)
            self.assertEqual(wait_for(4), (4, 0, 0))
            command(sc, 'stop', name)
            self.assertEqual(wait_for(1), (1, 0, 0))

        self.assertIsNone(query())
        command(sc, 'create', name, 'binPath=', image('provision'), 'start=', 'demand',
                'type=', 'own', 'obj=', 'NT SERVICE\\' + name)
        observer_created = False
        try:
            self.assertIsNone(query(observer))
            observer_image = subprocess.list2cmdline([sys._base_executable, '-I', '-B',
                str(root / 'scm_independent_denial.py'), observer, observer_sid, sid, str(data)])
            command(sc, 'create', observer, 'binPath=', observer_image, 'start=', 'demand',
                    'type=', 'own', 'obj=', 'NT SERVICE\\' + observer)
            observer_created = True
            # Both accounts receive outer staging RX before any private state exists.
            command(acl, str(root), '/grant:r', '*' + sid + ':(OI)(CI)RX',
                    '*' + observer_sid + ':(OI)(CI)RX', '/T')
            command(acl, str(data), '/grant:r', '*' + sid + ':(OI)(CI)M')
            cycle('provision')
            print('COMBINED_PROVISION=OK', flush=True)
            for i in range(2):
                cycle('service')
                print(f'COMBINED_CORE_CYCLE_{i + 1}=OK', flush=True)
            cycle('verify')
            print('COMBINED_ANCHOR_GENERATION_3=OK', flush=True)
            cycle('refusals')
            print('COMBINED_REFUSALS_PRESERVED=OK', flush=True)
            cycle('verify')
            print('COMBINED_ANCHOR_UNCHANGED_AFTER_REFUSALS=OK', flush=True)
            command(sc, 'start', observer)
            self.assertEqual(wait_for(4, observer), (4, 0, 0))
            command(sc, 'stop', observer)
            self.assertEqual(wait_for(1, observer), (1, 0, 0))
            print('COMBINED_INDEPENDENT_IDENTITY_DENIED=OK', flush=True)
            command(sc, 'config', name, 'binPath=', image('service'))
            command(sc, 'start', name)
            self.assertEqual(wait_for(4), (4, 0, 0))
            interrupt(sc, name, sys._base_executable)
            stopped = wait_for(1)
            self.assertNotEqual(stopped[1:], (0, 0), 'abrupt stop reported clean')
            print('COMBINED_ABRUPT_STOP=OK', flush=True)
            cycle('verify')
            print('COMBINED_ANCHOR_3_AFTER_INTERRUPTION=OK', flush=True)
            cycle('service')
            cycle('verify4')
            print('COMBINED_RESTART_ANCHOR_4=OK', flush=True)
            cycle('sidecars')
            print('COMBINED_SQLITE_SIDECAR_ACL_OWNER=OK', flush=True)
            cycle('verify4')
            print('COMBINED_ANCHOR_4_AFTER_SIDECARS=OK', flush=True)
            cycle('contention')
            print('COMBINED_EXCLUSIVE_WRITER_AND_RELEASE=OK', flush=True)
            cycle('verify5')
            print('COMBINED_ANCHOR_5_AFTER_CONTENTION=OK', flush=True)
            cycle('prepare_missing')
            command(sc, 'config', name, 'binPath=', image('service_missing'))
            start = command(sc, 'start', name, check=False)
            self.assertIn(start.returncode, (0, 1066))
            self.assertIsNone(re.search(r'(?m)^\s*STATE\s*:\s*4\b', start.stdout),
                              'SCM start reported RUNNING with missing secret')
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                current = query()
                self.assertIsNotNone(current)
                self.assertIn(current[0], (1, 2), 'unexpected admission state')
                if current[0] == 1:
                    self.assertEqual(current, (1, 1066, 1))
                    break
                time.sleep(0.25)
            else:
                self.fail('missing-secret refusal did not reach STOPPED')
            cycle('check_missing')
            print('COMBINED_SCM_MISSING_SECRET_REFUSED_PRESERVED=OK', flush=True)
            cycle('verify5')
            print('COMBINED_ANCHOR_5_AFTER_SCM_REFUSAL=OK', flush=True)
        finally:
            def remove(subject):
                current = query(subject)
                if current is not None:
                    try:
                        if current[0] == 2:
                            wait_for(4, subject)
                        if query(subject)[0] == 4:
                            command(sc, 'stop', subject)
                        wait_for(1, subject)
                    finally:
                        command(sc, 'delete', subject)
                deadline = time.monotonic() + 30
                while query(subject) is not None and time.monotonic() < deadline:
                    time.sleep(0.5)
                self.assertIsNone(query(subject), 'temporary service was not removed')
            try:
                if observer_created:
                    remove(observer)
            finally:
                remove(name)
        print('COMBINED_SERVICE_REMOVED=OK', flush=True)


if __name__ == '__main__':
    unittest.main()
