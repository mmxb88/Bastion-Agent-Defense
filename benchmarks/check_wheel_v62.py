"""Check exact Python payload and installed metadata; run outside source after install."""
import hashlib
import importlib.metadata
import json
import pathlib
import sys
import zipfile

def sha(data):
    return hashlib.sha256(data).hexdigest()

def inspect(wheel,source):
    expected={p.relative_to(source).as_posix():p.read_bytes() for p in (source/'bastion').rglob('*.py')}
    with zipfile.ZipFile(wheel) as z:
        files=z.namelist()
        assert len(files)==len(set(files))
        actual={name for name in files if name.startswith('bastion/')}
        assert actual==set(expected),(actual^set(expected))
        assert all(z.read(name)==data for name,data in expected.items())
        assert all(n.startswith('bastion/') or n.startswith('bastion_agent_defense-0.62.0a1.dist-info/') for n in files)
        assert not any(n.startswith(('tests/','benchmarks/','evidence/')) for n in files)
    print('V62_WHEEL '+json.dumps(dict(filename=wheel.name,sha256=sha(wheel.read_bytes()),bytes=wheel.stat().st_size,
          exact_python_files=len(expected)),sort_keys=True))

def installed():
    import bastion
    d=importlib.metadata.distribution('bastion-agent-defense')
    assert d.version=='0.62.0a1'
    assert any(e.group=='console_scripts' and e.name=='bastion-demo' and e.value=='bastion.demo:main' for e in d.entry_points)
    assert importlib.metadata.version('cryptography')=='46.0.4'
    assert pathlib.Path(bastion.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve())
    print('V62_INSTALLED '+json.dumps(dict(version=d.version,crypto=importlib.metadata.version('cryptography'),
          installed_in_venv=True),sort_keys=True))

if __name__=='__main__':
    if len(sys.argv)==3:
        inspect(pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2]))
    elif len(sys.argv)==1:
        installed()
    else:
        raise SystemExit('invalid arguments')
