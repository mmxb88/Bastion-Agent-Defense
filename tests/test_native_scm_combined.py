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
        stage = Path(os.environ['BASTION_SCM_STAGE']).resolve(strict=True)
        self.assertTrue((stage / 'bastion' / 'windows_service_host.py').is_file())

        def query():
            p = command(sc, 'query', name, check=False)
            if p.returncode == 1060:
                return None
            if p.returncode:
                raise RuntimeError('SCM query failed')
            values = [re.search(r'(?m)^\s*' + key + r'\s*:\s*(\d+)', p.stdout)
                      for key in ('STATE', 'WIN32_EXIT_CODE', 'SERVICE_EXIT_CODE')]
            if not all(values):
                raise RuntimeError('SCM status unavailable')
            return tuple(int(v.group(1)) for v in values)

        def wait_for(target):
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                current = query()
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
        for filename in ('scm_combined_host.py', 'scm_combined_fixture.py', 'scm_combined_refusals.py'):
            shutil.copyfile(Path(__file__).with_name(filename), root / filename)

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
        try:
            command(acl, str(root), '/grant:r', '*' + sid + ':(OI)(CI)RX', '/T')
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
        finally:
            current = query()
            if current is not None:
                try:
                    if current[0] == 2:
                        wait_for(4)
                    if query()[0] == 4:
                        command(sc, 'stop', name)
                    wait_for(1)
                finally:
                    command(sc, 'delete', name)
            deadline = time.monotonic() + 30
            while query() is not None and time.monotonic() < deadline:
                time.sleep(0.5)
            self.assertIsNone(query(), 'temporary service was not removed')
        print('COMBINED_SERVICE_REMOVED=OK', flush=True)


if __name__ == '__main__':
    unittest.main()
