import base64
import hashlib
import json
import stat
import tempfile
from types import SimpleNamespace
import importlib.util
from importlib.machinery import SourceFileLoader
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_loader('enroll', SourceFileLoader('enroll', str(ROOT / 'openstack-portal-enroll-instance-host-key')))
enroll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(enroll)


class EnrollmentTest(unittest.TestCase):
    def setUp(self):
        self.hosts = patch.object(enroll, 'ENROLLMENT_HOSTS', ['compute-a.example.invalid'])
        self.hosts.start()
        self.addCleanup(self.hosts.stop)
        blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 ' + bytes(range(32))
        self.key = 'ssh-ed25519 ' + base64.b64encode(blob).decode()
        self.fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
        self.console = ('-----BEGIN SSH HOST KEY FINGERPRINTS-----\n' + self.fp +
                        '\n-----END SSH HOST KEY FINGERPRINTS-----\n' +
                        '-----BEGIN SSH HOST KEY KEYS-----\n' + self.key +
                        '\n-----END SSH HOST KEY KEYS-----')

    def test_trusted_sections_and_matching_fingerprint(self):
        self.assertEqual(enroll.console_key(self.console), (self.key + '\n', self.fp))

    def test_user_key_or_mismatch_rejected(self):
        for value in (self.key + '\n' + self.fp, self.console.replace(self.fp, 'SHA256:AAAA')):
            with self.assertRaises(ValueError):
                enroll.console_key(value)

    def test_last_boot_sections_required(self):
        with self.assertRaises(ValueError):
            enroll.console_key(self.console + self.console.replace(self.fp, 'SHA256:AAAA'))

    def hybrid_console(self):
        kind = 'ssh-mldsa44-ed25519'
        blob = len(kind).to_bytes(4, 'big') + kind.encode() + (1344).to_bytes(4, 'big') + bytes(1344)
        key = kind + ' ' + base64.b64encode(blob).decode()
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
        console = ('-----BEGIN SSH HOST KEY KEYS-----\n'+key+'\n'+self.key+
                   '\n-----END SSH HOST KEY KEYS-----\n'+
                   '-----BEGIN SSH HOST KEY FINGERPRINTS-----\n'+fingerprint+'\n'+self.fp+
                   '\n-----END SSH HOST KEY FINGERPRINTS-----')
        return key, fingerprint, console

    def test_hybrid_selection_requires_independently_verified_current_fingerprint(self):
        key, fingerprint, console = self.hybrid_console()
        self.assertEqual((key+'\n', fingerprint),
                         enroll.console_key(console, 'ssh-mldsa44-ed25519', fingerprint))
        self.assertEqual((self.key+'\n', self.fp), enroll.console_key(console))
        for evidence, expected in ((console, None), (console, self.fp), (console, 'SHA256:AAAA'),
                                   (console+self.console, fingerprint),
                                   (console.replace(fingerprint, self.fp), fingerprint),
                                   (console.replace('ssh-mldsa44-ed25519 ', 'ssh-mldsa44-ed25519@openssh.com '), fingerprint)):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                enroll.console_key(evidence, 'ssh-mldsa44-ed25519', expected)

    def test_hybrid_selection_rejects_malformed_and_ambiguous_host_key_blobs(self):
        key, fingerprint, console = self.hybrid_console()
        malformed = base64.b64encode(base64.b64decode(key.split()[1])[:-1]).decode()
        with self.assertRaises(ValueError):
            enroll.console_key(console.replace(key.split()[1], malformed), 'ssh-mldsa44-ed25519', fingerprint)
        # Legacy enrollment must not guess between two independently printed keys.
        other = base64.b64decode(self.key.split()[1])[:-1]+b'X'
        other_key = 'ssh-ed25519 '+base64.b64encode(other).decode()
        other_fp = 'SHA256:'+base64.b64encode(hashlib.sha256(other).digest()).decode().rstrip('=')
        evidence = self.console.replace(self.key, self.key+'\n'+other_key).replace(self.fp, self.fp+'\n'+other_fp)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            enroll.console_key(evidence)

    def test_every_cloud_command_uses_configured_absolute_cli(self):
        with patch.object(enroll, 'OPENSTACK_BIN', '/opt/cloud-cli/bin/openstack'), patch.object(enroll.subprocess, 'check_output', return_value='{}') as command:
            enroll.server('00000000-0000-4000-8000-000000000010')
            enroll.run('openstack', 'console', 'log', 'show', 'fixture')
            enroll.run('openstack', 'server', 'list', '--all-projects')
            self.assertEqual(3, command.call_count)
            for call in command.call_args_list:
                self.assertEqual('/opt/cloud-cli/bin/openstack', call.args[0][0])
                self.assertEqual(30, call.kwargs['timeout'])

    def test_dry_run_does_not_write_and_applied_pin_is_idempotent(self):
        state = {'id': '11111111-1111-1111-1111-111111111111', 'project_id': 'a' * 32,
                 'status': 'ACTIVE', 'addresses': {'private': ['10.40.1.20']},
                 'OS-EXT-SRV-ATTR:host': 'compute-a.example.invalid', 'OS-EXT-STS:task_state': None}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(enroll, 'PIN_DIR', root), patch.object(enroll, 'trusted_directory'), patch.object(enroll, 'server', return_value=state), patch.object(enroll, 'run', return_value=self.console):
                self.assertFalse(enroll.enroll(state['id'], state['project_id'], False)['applied'])
                self.assertEqual([], list(root.iterdir()))
                self.assertTrue(enroll.enroll(state['id'], state['project_id'], True)['applied'])
                pin = root / (state['id']+'.pub')
                identity = pin.stat().st_ino
                with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)):
                    enroll.enroll(state['id'], state['project_id'], True)
                self.assertEqual(identity, pin.stat().st_ino)
                self.assertEqual(self.key+'\n', pin.read_text())
                self.assertEqual([pin], list(root.iterdir()))

    def test_wrong_project_rejected_before_console(self):
        state = {'id': '11111111-1111-1111-1111-111111111111', 'project_id': 'a' * 32}
        with patch.object(enroll, 'server', return_value=state), patch.object(enroll, 'run') as read:
            with self.assertRaises(ValueError):
                enroll.enroll(state['id'], 'b' * 32, False)
            read.assert_not_called()

    def test_unconfigured_or_disallowed_compute_host_is_rejected(self):
        state = {'id': '11111111-1111-1111-1111-111111111111', 'project_id': 'a' * 32,
                 'status': 'ACTIVE', 'addresses': 'tenant=10.40.1.20',
                 'OS-EXT-SRV-ATTR:host': 'unapproved.example.invalid', 'OS-EXT-STS:task_state': None}
        with patch.object(enroll, 'server', return_value=state), patch.object(enroll, 'run') as read:
            with self.assertRaises(ValueError):
                enroll.enroll(state['id'], state['project_id'], False)
            with patch.object(enroll, 'ENROLLMENT_HOSTS', []):
                with self.assertRaisesRegex(ValueError, 'configure enrollmentHosts'):
                    enroll.enroll(state['id'], state['project_id'], False)
            read.assert_not_called()

    def test_lifecycle_race_rejected(self):
        state = {'id': '11111111-1111-1111-1111-111111111111', 'project_id': 'a' * 32,
                 'status': 'ACTIVE', 'addresses': {'private': ['192.168.1.2']},
                 'OS-EXT-SRV-ATTR:host': 'compute-a.example.invalid', 'OS-EXT-STS:task_state': None}
        changed = dict(state, status='REBUILD')
        with patch.object(enroll, 'server', side_effect=[state, changed]), patch.object(enroll, 'run', return_value=self.console):
            with self.assertRaises(ValueError):
                enroll.enroll(state['id'], state['project_id'], False)

    def test_changed_pin_never_replaced(self):
        state = {'id': '11111111-1111-1111-1111-111111111111', 'project_id': 'a' * 32,
                 'status': 'ACTIVE', 'addresses': {'private': ['192.168.1.2']},
                 'OS-EXT-SRV-ATTR:host': 'compute-a.example.invalid', 'OS-EXT-STS:task_state': None}
        with tempfile.TemporaryDirectory() as directory:
            pin = Path(directory) / (state['id'] + '.pub')
            pin.write_text('previous verified key')
            with patch.object(enroll, 'PIN_DIR', Path(directory)), patch.object(enroll, 'trusted_directory'), patch.object(enroll, 'server', return_value=state), patch.object(enroll, 'run', return_value=self.console), patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)):
                with self.assertRaisesRegex(ValueError, 'changed pin'):
                    enroll.enroll(state['id'], state['project_id'], True)
            self.assertEqual(pin.read_text(), 'previous verified key')

    def test_explicit_hybrid_enrollment_neither_rotates_nor_downgrades_existing_pin(self):
        key, fingerprint, console = self.hybrid_console()
        state = {'id': '11111111-1111-1111-1111-111111111111', 'project_id': 'a'*32,
                 'status': 'ACTIVE', 'addresses': {'private':['192.168.1.2']},
                 'OS-EXT-SRV-ATTR:host':'compute-a.example.invalid', 'OS-EXT-STS:task_state':None}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pin = root / (state['id']+'.pub')
            with patch.object(enroll, 'PIN_DIR', root), patch.object(enroll, 'trusted_directory'), \
                    patch.object(enroll, 'server', return_value=state), patch.object(enroll, 'run', return_value=console):
                enroll.enroll(state['id'], state['project_id'], True,
                              kind='ssh-mldsa44-ed25519', expected_fingerprint=fingerprint)
                self.assertEqual(key+'\n', pin.read_text())
                identity = pin.stat().st_ino
                with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)):
                    enroll.enroll(state['id'], state['project_id'], True,
                                  kind='ssh-mldsa44-ed25519', expected_fingerprint=fingerprint)
                    with self.assertRaisesRegex(ValueError, 'changed pin'):
                        enroll.enroll(state['id'], state['project_id'], True)
                self.assertEqual(identity, pin.stat().st_ino)
                self.assertEqual(key+'\n', pin.read_text())
                pin.write_text(self.key+'\n')
                with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)):
                    with self.assertRaisesRegex(ValueError, 'changed pin'):
                        enroll.enroll(state['id'], state['project_id'], True,
                                      kind='ssh-mldsa44-ed25519', expected_fingerprint=fingerprint)
                self.assertEqual(self.key+'\n', pin.read_text())

    def test_unchanged_verified_cache_skips_console(self):
        instance = '11111111-1111-1111-1111-111111111111'
        snapshot = {'id': instance}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / (instance + '.pub')).write_text(self.key)
            (root / '.enrollment-state.json').write_text(json.dumps({instance: {
                'snapshot': snapshot, 'result': 'enrolled',
                'pin_sha256': hashlib.sha256(self.key.encode()).hexdigest()}}))
            with patch.object(enroll, 'PIN_DIR', root), patch.object(enroll, 'trusted_directory'), patch.object(enroll, 'server', return_value=snapshot), patch.object(enroll, 'run', return_value=json.dumps([{'ID': instance}])) as read, patch.object(enroll, 'enroll') as enroll_key, patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600)):
                self.assertFalse(enroll.reconcile())
                enroll_key.assert_not_called()
                self.assertEqual(read.call_count, 1)


if __name__ == '__main__':
    unittest.main()
