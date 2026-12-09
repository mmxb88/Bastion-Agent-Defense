"""Build a source-preview distribution from a stable pre-staged dependency tree.

Archive reproducibility is scoped to identical input bytes, not pip resolution.
The outer SHA-256 and inner manifest pin must be verified using a trusted
channel. No signing key, package downloads, installer execution or publishing.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from zipfile import ZipFile,ZipInfo,ZIP_DEFLATED

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from bastion.distribution_manifest import inventory,verify

_INSTALLER_FILES=(
    'deploy/windows/install_endpoint.py','deploy/windows/endpoint_bootstrap.py',
    'deploy/windows/endpoint_dashboard.py','bastion/windows_status_access.py',
    'bastion/__init__.py','bastion/windows_install_plan.py',
    'bastion/windows_acl.py','bastion/windows_storage.py',
    'bastion/distribution_manifest.py','bastion/protected_file_policy.py',
    'bastion/protected_file_review.py','docs/v100-operator-guide.md',
)


def build(stage,output):
    stage,output=Path(stage),Path(output)
    if not stage.is_absolute() or not output.is_absolute() or output.exists():
        raise ValueError('absolute existing staging and new output required')
    if output.suffix.lower()!='.zip' or output.parent.resolve(strict=True)!=output.parent:
        raise ValueError('unaliased ZIP output required')
    if output==stage or stage in output.parents:
        raise ValueError('output must be outside input')
    raw=inventory(stage)
    pin=hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        tree=Path(tmp).resolve()
        shutil.copytree(stage,tree/'packages')
        verify(tree/'packages',raw,pin)
        for relative in _INSTALLER_FILES:
            dest=tree/relative
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/relative,dest)
        (tree/'packages.manifest.json').write_bytes(raw)
        (tree/'packages.manifest.sha256').write_text(pin+'\n',encoding='ascii')
        (tree/'INSTALL.txt').write_text(
            'Bastion experimental Windows source preview. Not a signed commercial installer.\n'
            'Use only in an authorized isolated Windows lab. Verify the outer ZIP SHA-256\n'
            'against a trusted release channel before extracting. Use a trusted machine-wide\n'
            'Python 3.11+ compatible with the staged native dependencies.\n'
            'Run deploy/windows/install_endpoint.py install using the absolute packages path,\n'
            'the packages.manifest.json path, its independently pinned SHA-256 and explicit\n'
            '--confirm-trusted-staging. Use unregister to remove the service while retaining data.\n'
            'Optional --status-reader-sid grants an explicitly selected account read-only status.\n'
            'Optional --protected-policy and --protected-policy-sha256 require approved bytes and pin.\n'
            'Existing read permission for the service identity is required; no application ACL grant.\n'
            'The reader can launch installed code/endpoint_dashboard.py using Python -I -B.\n'
            'See docs/v100-operator-guide.md for the complete operator procedure.\n'
            'Use Configure trusted references to supply independent policy and package digests.\n'
            'The release packages manifest covers installed code/packages, not all of code.\n'
            'Optional independent continuity monitor is available in the installed Python package.\n'
            'Its operator-owned journal is not authenticated evidence and requires a trusted output directory.\n'
            'Unregister retains data, including the last report and its reader permissions.\n'
            'No system-wide network blocking or real-attack efficacy qualification.\n',
            encoding='ascii')
        # Fixed ordering, timestamps, mode and compression for identical inputs.
        with ZipFile(output,'x',compression=ZIP_DEFLATED,compresslevel=9) as archive:
            for path in sorted(p for p in tree.rglob('*') if p.is_file()):
                item=ZipInfo(path.relative_to(tree).as_posix(),date_time=(2026,1,1,0,0,0))
                item.create_system=3
                item.external_attr=0o100644<<16
                item.compress_type=ZIP_DEFLATED
                archive.writestr(item,path.read_bytes(),compress_type=ZIP_DEFLATED,compresslevel=9)
    return {'archive':output.name,'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),
            'size':output.stat().st_size,'manifest_sha256':pin}


def main(argv=None):
    parser=argparse.ArgumentParser(description='Build experimental offline Windows preview ZIP')
    parser.add_argument('--stage',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args(argv)
    print(json.dumps(build(args.stage,args.output),sort_keys=True))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
