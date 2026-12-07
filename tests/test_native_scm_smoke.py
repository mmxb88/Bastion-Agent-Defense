"""One-off SCM registration probe, restricted to an opted-in disposable CI VM.

No application data, network listener, automatic start or account password.
Only the uniquely named temporary test service is created and deleted.
"""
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


def command(*args, check=True):
    p = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=45)
    if check and p.returncode:
        raise RuntimeError(f'command failed ({p.returncode}): {p.stdout} {p.stderr}')
    return p


@unittest.skipUnless(sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true'
                     and os.environ.get('BASTION_SCM_PROBE') == '1',
                     'explicit disposable Windows CI opt-in required')
class NativeScmSmokeTests(unittest.TestCase):
    def test_virtual_account_start_stop_restart(self):
        name = 'BastionScmLab' + uuid.uuid4().hex
        system = Path(os.environ['SystemRoot']) / 'System32'
        sc, acl = str(system / 'sc.exe'), str(system / 'icacls.exe')
        result = command(sc, 'showsid', name)
        ids = re.findall(r'S-1-5-80-(?:\d+-){4}\d+', result.stdout)
        self.assertEqual(len(set(ids)), 1)
        sid = ids[0]
        account = 'NT SERVICE\\' + name

        def query():
            p = command(sc, 'query', name, check=False)
            if p.returncode == 1060:
                return None
            if p.returncode:
                raise RuntimeError('SCM query failed')
            state = re.search(r'(?m)^\s*STATE\s*:\s*(\d+)', p.stdout)
            code = re.search(r'(?m)^\s*WIN32_EXIT_CODE\s*:\s*(\d+)', p.stdout)
            specific = re.search(r'(?m)^\s*SERVICE_EXIT_CODE\s*:\s*(\d+)', p.stdout)
            if not all((state, code, specific)):
                raise RuntimeError('SCM status unavailable')
            return tuple(int(x.group(1)) for x in (state, code, specific))

        def wait_for(target):
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                current = query()
                if current is None:
                    raise RuntimeError('test service unexpectedly missing')
                if current[0] == target:
                    return current
                if target == 4 and current[0] == 1:
                    raise RuntimeError(f'service refused startup: {current}')
                time.sleep(0.25)
            raise RuntimeError(f'SCM state {target} not reached')

        with tempfile.TemporaryDirectory(prefix='BastionScmLab-', dir=os.environ['ProgramData']) as tmp:
            root = Path(tmp).resolve()
            command(acl, str(root), '/inheritance:r', '/grant:r',
                    '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
            package = root / 'bastion'
            package.mkdir()
            (package / '__init__.py').write_bytes(b'')
            from bastion import windows_scm, service_lifecycle
            for mod in (windows_scm, service_lifecycle):
                source = Path(mod.__file__)
                shutil.copyfile(source, package / source.name)
            probe = root / 'scm_smoke_host.py'
            shutil.copyfile(Path(__file__).with_name(probe.name), probe)
            image = subprocess.list2cmdline([sys._base_executable, '-I', '-B', str(probe), name, sid])
            self.assertIsNone(query(), 'unique service name already exists')
            command(sc, 'create', name, 'binPath=', image, 'start=', 'demand',
                    'type=', 'own', 'obj=', account)
            try:
                # The account must exist before icacls resolves its SID.
                # Grant only read/execute on the isolated probe, never on host data.
                command(acl, str(root), '/grant:r', '*' + sid + ':(OI)(CI)RX', '/T')
                print('SCM_PROBE_ACL=OK', flush=True)
                for cycle in range(2):
                    command(sc, 'start', name)
                    self.assertEqual(wait_for(4), (4, 0, 0))
                    command(sc, 'stop', name)
                    self.assertEqual(wait_for(1), (1, 0, 0))
                    print(f'SCM_CYCLE_{cycle + 1}=OK', flush=True)
            finally:
                current = query()
                if current is not None:
                    try:
                        if current[0] != 1:
                            if current[0] == 2:
                                wait_for(4)
                            if query()[0] == 4:
                                command(sc, 'stop', name)
                            wait_for(1)
                    finally:
                        command(sc, 'delete', name)
                deadline = time.monotonic() + 30
                while query() is not None and time.monotonic() < deadline:
                    time.sleep(0.25)
                self.assertIsNone(query(), 'temporary service was not removed')


if __name__ == '__main__':
    unittest.main()
