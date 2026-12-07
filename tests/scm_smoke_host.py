"""Disposable SCM callback probe; never starts the persistent engine."""
import csv
import ctypes
import os
from pathlib import Path
import subprocess
import sys


def main():
    # Isolated Python (-I) intentionally omits the script directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from bastion.windows_scm import run_scm

    if sys.platform != 'win32' or len(sys.argv) != 3:
        return 2
    name, expected_sid = sys.argv[1:]
    if not name.startswith('BastionScmLab'):
        return 2

    def admit():
        exe = Path(os.environ['SystemRoot']) / 'System32' / 'whoami.exe'
        output = subprocess.run([str(exe), '/user', '/fo', 'csv', '/nh'],
                                capture_output=True, timeout=10, check=True)
        rows = list(csv.reader(output.stdout.decode('ascii', errors='replace').splitlines()))
        if len(rows) != 1 or len(rows[0]) != 2 or rows[0][1] != expected_sid:
            return False
        if not expected_sid.startswith('S-1-5-80-'):
            return False
        if ctypes.WinDLL('shell32').IsUserAnAdmin():
            return False
        return True

    return run_scm(name, admit, lambda: True)


if __name__ == '__main__':
    raise SystemExit(main())
