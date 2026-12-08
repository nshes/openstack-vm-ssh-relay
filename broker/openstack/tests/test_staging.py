import importlib.util
import json
from pathlib import Path
import subprocess
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('stage_install', ROOT / 'stage_install.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


class StagingTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which('visudo'), 'visudo is not installed')
    def test_sudoers_example_parses_without_activating_any_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sudoers'
            path.write_bytes((ROOT / 'examples/sudoers').read_bytes())
            result = subprocess.run([shutil.which('visudo'), '-cf', str(path)], capture_output=True, timeout=5)
            self.assertEqual(0, result.returncode, result.stderr.decode())
        text = (ROOT / 'examples/sudoers').read_text()
        self.assertNotIn('*', text)
        self.assertNotIn('/usr/bin/python', text)
        self.assertNotIn('/bin/bash', text)
        self.assertIn('portal-api ALL=(root) NOPASSWD: NOSETENV: /usr/local/sbin/openstack-portal-ssh-host-key', text)

    def test_default_is_print_only_and_staging_never_overwrites(self):
        result = subprocess.run(['python3', '-B', str(ROOT / 'stage_install.py')], capture_output=True, check=True)
        plan = json.loads(result.stdout)
        self.assertFalse(plan['staged'])
        self.assertEqual('root:root', plan['requiredLiveOwner'])
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'stage'
            result = subprocess.run(['python3', '-B', str(ROOT / 'stage_install.py'), '--destdir', str(target)],
                                    capture_output=True, check=True)
            self.assertTrue(json.loads(result.stdout)['staged'])
            for source, (name, mode) in stage.FILES.items():
                path = target / name
                self.assertEqual((ROOT / source).read_bytes(), path.read_bytes())
                self.assertEqual(mode, path.stat().st_mode & 0o777)
            self.assertFalse((target / 'etc/sudoers.d').exists())
            self.assertFalse((target / 'etc/openstack-portal/broker.json').exists())
            rejected = subprocess.run(['python3', '-B', str(ROOT / 'stage_install.py'), '--destdir', str(target)], capture_output=True)
            self.assertNotEqual(0, rejected.returncode)
            self.assertIn(b'must not exist', rejected.stderr)


if __name__ == '__main__':
    unittest.main()
