import base64
import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import broker_policy as policy

INSTANCE = '00000000-0000-4000-8000-000000000010'
ROUTER = '00000000-0000-4000-8000-000000000020'
LSTAT = Path.lstat


def trusted_stat(path):
    """Model root ownership; never chown a fixture or touch /etc."""
    values = list(LSTAT(path))
    values[4] = 0
    values[0] &= ~0o022
    return os.stat_result(values)


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = policy.DEFAULTS | {
            'openrc': str(self.root / 'openrc'), 'openstack': str(self.root / 'openstack'),
            'knownHosts': str(self.root / 'known_hosts'), 'caRoot': str(self.root / 'ca'),
            'sessionRoot': str(self.root / 'sessions'), 'hostKeyDirectory': str(self.root / 'pins'),
            'hybridBinDirectory': str(self.root / 'hybrid'), 'enrollmentHosts': ['compute-a.example.invalid'],
        }
        for name in ('openrc', 'openstack'):
            path = self.root / name
            path.write_text('')
            path.chmod(0o700)
        self.path = self.root / 'broker.json'
        self.write_config(self.config)
        self.addCleanup(patch.stopall)
        patch.object(policy, 'CONFIG', self.path).start()

    def write_config(self, config):
        self.path.write_text(json.dumps(config))
        self.path.chmod(0o600)

    def load(self):
        with patch.object(Path, 'lstat', trusted_stat):
            return policy.load_config()

    def test_configuration_is_root_owned_and_ignores_caller_environment(self):
        with self.assertRaisesRegex(ValueError, 'untrusted administrative path'):
            policy.load_config()
        with patch.dict(os.environ, {'KOLLA_OPENRC': '/tmp/bad', 'KOLLA_ROOT': '/tmp/bad', 'BROKER_CONFIG': '/tmp/bad'}):
            self.assertEqual(self.config, self.load())
        self.path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'must be private'):
            self.load()

    def test_schema_rejects_duplicate_unknown_and_untrusted_paths(self):
        self.path.write_text('{"openrc":"/first","openrc":"/second"}')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.load()
        self.write_config(self.config | {'command': 'bash'})
        with self.assertRaises(ValueError):
            self.load()
        linked = self.root / 'linked-openrc'
        linked.symlink_to(self.root / 'openrc')
        self.write_config(self.config | {'openrc': str(linked)})
        with self.assertRaisesRegex(ValueError, 'untrusted administrative path'):
            self.load()
        self.write_config(self.config | {'caRoot': '/etc/../tmp'})
        with self.assertRaises(ValueError):
            self.load()

    def test_remote_proxy_is_pinned_noninteractive_and_fixed_command(self):
        for name in ('proxy-key', 'proxy-known'):
            (self.root / name).write_text('fixture')
            (self.root / name).chmod(0o600)
        entry = {'host': '192.0.2.10', 'user': 'root', 'privateKey': str(self.root / 'proxy-key'),
                 'knownHosts': str(self.root / 'proxy-known')}
        self.write_config(self.config | {'routerSshProxies': {ROUTER: entry}})
        config = self.load()
        args = shlex.split(policy.router_proxy_command(config, ROUTER, '10.40.1.20'))
        for value in ('StrictHostKeyChecking=yes', 'GlobalKnownHostsFile=/dev/null', 'IdentityAgent=none',
                      'HostKeyAlias=openstack-portal-guest-proxy', 'ClearAllForwardings=yes', 'PermitLocalCommand=no'):
            self.assertIn(value, args)
        self.assertEqual(['root@192.0.2.10', 'guest-proxy', ROUTER, '10.40.1.20'], args[-4:])
        self.assertEqual('', policy.router_proxy_command(config, INSTANCE, '10.40.1.20'))
        for changes in ({'user':'ubuntu'}, {'command':'sh'}, {'host':'127.0.0.1'},
                        {'privateKey':str(self.root / 'proxy%h')}, {'privateKey':str(self.root / 'absent')}):
            self.write_config(self.config | {'routerSshProxies': {ROUTER: entry | changes}})
            with self.assertRaises((ValueError, OSError)):
                self.load()

    def test_pin_reader_outputs_only_valid_public_key_and_rejects_multiple_lines(self):
        pins = self.root / 'pins'
        pins.mkdir()
        blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 ' + bytes(range(32))
        public = 'ssh-ed25519 '+base64.b64encode(blob).decode()
        pin = pins / (INSTANCE+'.pub')
        pin.write_text(public+' fixture-comment\n')
        with patch.object(Path, 'lstat', trusted_stat):
            self.assertEqual(public, policy.read_pin(self.config, INSTANCE))
            pin.write_text(public+'\n'+public+'\n')
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                policy.read_pin(self.config, INSTANCE)
            pin.write_text('ssh-rsa '+public.split()[1]+'\n')
            with self.assertRaisesRegex(ValueError, 'encoding'):
                policy.read_pin(self.config, INSTANCE)
        pin.unlink()
        pin.symlink_to(self.root / 'openrc')
        with patch.object(Path, 'lstat', trusted_stat):
            with self.assertRaisesRegex(ValueError, 'untrusted'):
                policy.read_pin(self.config, INSTANCE)

    def test_hybrid_pin_requires_current_wire_encoding_and_native_keygen(self):
        pins = self.root / 'pins'
        pins.mkdir()
        binary = self.root / 'hybrid'
        binary.mkdir()
        (binary / 'ssh-keygen').touch()
        kind = 'ssh-mldsa44-ed25519'
        blob = len(kind).to_bytes(4, 'big') + kind.encode() + (1344).to_bytes(4, 'big') + bytes(1344)
        public = kind + ' ' + base64.b64encode(blob).decode()
        pin = pins / (INSTANCE+'.pub')
        pin.write_text(public+'\n')
        with patch.object(Path, 'lstat', trusted_stat), patch.object(policy.subprocess, 'run') as verify:
            self.assertEqual(public, policy.read_pin(self.config, INSTANCE))
            self.assertEqual(str(binary / 'ssh-keygen'), verify.call_args.args[0][0])
            self.assertEqual(5, verify.call_args.kwargs['timeout'])
            for malformed in (blob[:-1], blob[:4]+b'X'+blob[5:], b''):
                pin.write_text(kind+' '+base64.b64encode(malformed).decode()+'\n')
                with self.assertRaises(ValueError):
                    policy.read_pin(self.config, INSTANCE)
            self.assertEqual(1, verify.call_count)

    def test_hybrid_marker_is_uuid_scoped_and_rejects_symlink_or_writable_policy(self):
        marker = self.root / 'ca' / 'mldsa44-ed25519' / 'required' / (INSTANCE+'.enabled')
        marker.parent.mkdir(parents=True)
        with patch.object(Path, 'lstat', trusted_stat):
            self.assertFalse(policy.hybrid_required(self.config, INSTANCE))
            marker.touch()
            self.assertTrue(policy.hybrid_required(self.config, INSTANCE))
            marker.unlink()
            marker.symlink_to(self.root / 'openrc')
            with self.assertRaises(ValueError):
                policy.hybrid_required(self.config, INSTANCE)
        marker.unlink()
        marker.touch(mode=0o666)
        marker.chmod(0o666)
        def writable_leaf(path):
            info = list(trusted_stat(path))
            if path == marker:
                info[0] = LSTAT(path).st_mode
            return os.stat_result(info)
        with patch.object(Path, 'lstat', writable_leaf), self.assertRaises(ValueError):
            policy.hybrid_required(self.config, INSTANCE)

    def test_hybrid_client_and_keygen_must_be_physical_trusted_executables(self):
        binary = self.root / 'hybrid'
        binary.mkdir()
        for name in ('ssh', 'ssh-keygen'):
            (binary / name).touch(mode=0o700)
        with patch.object(policy, 'load_config', return_value=self.config), \
                patch.object(policy.sys, 'argv', ['policy', 'hybrid-tools']), \
                patch.object(Path, 'lstat', trusted_stat):
            policy.main()
            (binary / 'ssh').chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'not executable'):
                policy.main()
            (binary / 'ssh').unlink()
            (binary / 'ssh').symlink_to(binary / 'ssh-keygen')
            with self.assertRaisesRegex(ValueError, 'untrusted'):
                policy.main()

    def test_legacy_key_snapshot_rejects_symlink_special_file_permissions_and_oversize(self):
        keys = self.root / 'legacy'
        keys.mkdir(mode=0o700)
        source = keys / 'portal-key-alice'
        source.write_bytes(b'fixture-private-key')
        source.chmod(0o600)
        destination = self.root / 'session' / 'key'
        destination.parent.mkdir(mode=0o700)
        fstat = os.fstat
        def fixture_stat(fd):
            values = list(fstat(fd))
            # Model /tmp as a trusted ancestor; leaf and test directory modes stay real.
            if values[1] == Path('/tmp').stat().st_ino:
                values[0] &= ~0o022
            return os.stat_result(values)
        with patch.object(policy, 'LEGACY_KEY_DIRECTORY', keys), \
                patch.object(policy.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=os.geteuid())), \
                patch.object(policy.os, 'fstat', fixture_stat), patch.object(Path, 'lstat', trusted_stat):
            policy.stage_legacy_key('alice', destination)
            self.assertEqual(b'fixture-private-key', destination.read_bytes())
            self.assertEqual(0o600, destination.stat().st_mode & 0o777)
            source.write_bytes(b'changed source')
            self.assertEqual(b'fixture-private-key', destination.read_bytes())
            with self.assertRaises(FileExistsError):
                policy.stage_legacy_key('alice', destination)
            destination.unlink()
            for mode in (0o644, 0o660):
                source.chmod(mode)
                with self.assertRaises(ValueError):
                    policy.stage_legacy_key('alice', destination)
                self.assertFalse(destination.exists())
            source.chmod(0o600)
            source.write_bytes(bytes(65537))
            with self.assertRaisesRegex(ValueError, 'too large'):
                policy.stage_legacy_key('alice', destination)
            source.unlink()
            source.symlink_to(self.root / 'openrc')
            with self.assertRaises(OSError):
                policy.stage_legacy_key('alice', destination)
            source.unlink()
            os.mkfifo(source)
            with self.assertRaises(ValueError):
                policy.stage_legacy_key('alice', destination)
            source.unlink()
            source.touch(mode=0o600)
            keys.chmod(0o777)
            with self.assertRaises(ValueError):
                policy.stage_legacy_key('alice', destination)
            with self.assertRaises(ValueError):
                policy.stage_legacy_key('--help', destination)


if __name__ == '__main__':
    unittest.main()
