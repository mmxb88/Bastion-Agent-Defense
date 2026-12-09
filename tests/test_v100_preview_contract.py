import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from bastion.distribution_manifest import inventory,verify
from bastion.distribution_watch import load_distribution_watch


class PreviewContractTests(unittest.TestCase):
    def test_real_archive_contains_guide_and_verifiable_package_scope(self):
        root=Path(__file__).resolve().parents[1]
        spec=importlib.util.spec_from_file_location('preview_builder',root/'deploy/windows/build_preview.py')
        builder=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve()
            stage=base/'stage'
            stage.mkdir()
            (stage/'fixture.py').write_bytes(b'original')
            expected=inventory(stage)
            pin=hashlib.sha256(expected).hexdigest()
            archive=base/'preview.zip'
            repeat=base/'repeat.zip'
            receipt=builder.build(stage,archive)
            builder.build(stage,repeat)
            self.assertEqual(archive.read_bytes(),repeat.read_bytes())
            self.assertEqual(receipt['manifest_sha256'],pin)
            self.assertEqual(receipt['sha256'],hashlib.sha256(archive.read_bytes()).hexdigest())
            extracted=base/'extracted'
            with ZipFile(archive) as z:
                self.assertIn('docs/v100-operator-guide.md',z.namelist())
                self.assertEqual(z.read('docs/v100-operator-guide.md'),(root/'docs/v100-operator-guide.md').read_bytes())
                self.assertIn(b'code/packages',z.read('INSTALL.txt'))
                z.extractall(extracted)
            self.assertTrue(verify(extracted/'packages',expected,pin))
            self.assertEqual((extracted/'packages.manifest.sha256').read_text().strip(),pin)
            watch=load_distribution_watch(extracted/'packages',extracted/'packages.manifest.json',pin)
            self.assertEqual(watch.poll().current,'matched')
            (extracted/'packages'/'fixture.py').write_bytes(b'changed')
            self.assertEqual(watch.poll().current,'changed')
            with self.assertRaises(ValueError):
                verify(extracted/'packages',expected,pin)

    def test_dashboard_entry_point_declared(self):
        import tomllib
        root=Path(__file__).resolve().parents[1]
        config=tomllib.loads((root/'pyproject.toml').read_text(encoding='utf-8'))
        self.assertEqual(config['project']['scripts']['bastion-windows-dashboard'],
                         'bastion.windows_endpoint_gui:main')
