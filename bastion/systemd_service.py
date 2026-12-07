"""Systemd credential-file adapter for the supervised Linux sample."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys
from .credential_vault import validate_password
from .local_supervisor import supervise

CREDENTIAL='bastion-passphrase'


def read_credential(directory):
    if not directory or not Path(directory).is_absolute():
        raise ValueError('absolute credential directory required')
    path=Path(directory)/CREDENTIAL
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)&0o077 or st.st_size>1025:
            raise ValueError('private bounded credential file required')
        data=f.read(1026)
    if data.endswith(b'\n'): data=data[:-1]
    if b'\n' in data or b'\r' in data or b'\x00' in data:
        raise ValueError('invalid credential line')
    validate_password(data)
    return data


def main(argv=None):
    p=argparse.ArgumentParser(description='Bastion supervised systemd credential adapter')
    p.add_argument('state',type=Path)
    p.add_argument('--external-witness',type=Path)
    args=p.parse_args(argv)
    try:
        if sys.platform!='linux' or os.getuid()==0:
            raise ValueError('non-root Linux service account required')
        password=read_credential(os.environ.get('CREDENTIALS_DIRECTORY'))
        report=supervise(args.state.absolute(),password,external_witness=args.external_witness)
        print(json.dumps(report,sort_keys=True),flush=True)
        return 0 if report['status']=='stopped' else 2
    except (OSError,ValueError,RuntimeError,EOFError) as exc:
        print('Bastion system service refused: '+type(exc).__name__,file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
