"""Private Linux witness launcher; loopback only, trusted owner/parent required."""
import argparse
import os
from pathlib import Path
import ssl
import stat
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from .remote_witness_store import WitnessStore
from .remote_witness_server import WitnessHTTPServer

FILES = frozenset({'client.pub', 'witness.key', 'cert.pem', 'tls.key'})
DB = 'witness.db'


def _private(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or (not directory and info.st_nlink != 1)):
        raise ValueError('private owner-only witness storage required')


def _read(path, size):
    _private(path)
    with path.open('rb') as file:
        raw = file.read(size + 1)
    if len(raw) != size:
        raise ValueError('invalid raw key size')
    return raw


def open_store(root, instance, stream, *, initialize=False):
    if sys.platform != 'linux' or type(initialize) is not bool:
        raise ValueError('explicit Linux witness profile required')
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError('absolute unaliased witness directory required')
    _private(root, True)
    expected = FILES if initialize else FILES | {DB}
    if {path.name for path in root.iterdir()} != expected:
        raise ValueError('unexpected witness directory inventory')
    for name in sorted(expected):
        _private(root / name)
    client = Ed25519PublicKey.from_public_bytes(_read(root / 'client.pub', 32))
    signer = Ed25519PrivateKey.from_private_bytes(_read(root / 'witness.key', 32))
    for name in ('cert.pem', 'tls.key'):
        if not 0 < (root / name).stat().st_size <= 65536:
            raise ValueError('invalid TLS file size')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root / 'cert.pem', root / 'tls.key', password=lambda: '')
    return WitnessStore(root / DB, instance=instance, stream=stream,
                        client_key=client, witness_key=signer, initialize=initialize)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Private Bastion Linux witness lab')
    parser.add_argument('action', choices=('init', 'serve'))
    parser.add_argument('root', type=Path)
    parser.add_argument('--instance', required=True)
    parser.add_argument('--stream', required=True)
    parser.add_argument('--port', type=int, default=8443)
    args = parser.parse_args(argv)
    try:
        if not 1 <= args.port <= 65535:
            raise ValueError('invalid port')
        store = open_store(args.root, args.instance, args.stream,
                           initialize=args.action == 'init')
        if args.action == 'init':
            print('Witness initialized; no listener started.', flush=True)
            return 0
        with WitnessHTTPServer(store, certfile=args.root / 'cert.pem',
                               keyfile=args.root / 'tls.key', port=args.port) as server:
            print('Witness listening on 127.0.0.1 only.', flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        return 0
    except Exception:
        print('Witness refused or unavailable; do not reinitialize.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    os.umask(0o077)
    raise SystemExit(main())
