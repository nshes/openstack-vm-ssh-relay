import base64
import json
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import broker_policy as policy

INSTANCE = '00000000-0000-4000-8000-000000000010'
ROUTER = '00000000-0000-4000-8000-000000000020'
ROUTER_INFO = {'id': ROUTER, 'project_id': 'a' * 32}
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
            'projectRouters': {'a' * 32: ROUTER},
            'hostKeyDirectory': str(self.root / 'pins'),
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
        self.write_config(self.config | {'hostKeyDirectory': '/etc/../tmp'})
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
        args = shlex.split(policy.transport_command(config, 'a' * 32, ROUTER_INFO, '10.40.1.20', INSTANCE, '20'))
        for value in ('StrictHostKeyChecking=yes', 'GlobalKnownHostsFile=/dev/null', 'IdentityAgent=none',
                      'HostKeyAlias=openstack-vm-guest-proxy', 'ClearAllForwardings=yes', 'PermitLocalCommand=no'):
            self.assertIn(value, args)
        self.assertEqual(['root@192.0.2.10', 'guest-proxy', ROUTER, '10.40.1.20'], args[-4:])
        with self.assertRaisesRegex(ValueError, 'not approved'):
            policy.transport_command(config, 'a' * 32, ROUTER_INFO | {'id': INSTANCE}, '10.40.1.20', INSTANCE, '20')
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


    def test_only_explicit_project_router_pairs_are_allowed_even_locally(self):
        route = policy.transport_command
        self.assertEqual('qrouter', route(self.load(), 'a' * 32, ROUTER_INFO, '10.40.1.20', INSTANCE, '20'))
        for mapping in ({}, {'b' * 32: ROUTER}, {'a' * 32: INSTANCE}):
            self.write_config(self.config | {'projectRouters': mapping})
            with self.assertRaisesRegex(ValueError, 'not approved'):
                route(self.load(), 'a' * 32, ROUTER_INFO, '10.40.1.20', INSTANCE, '20')
        for malformed in ([], {'a' * 32: 'edge-west'}, {'': ROUTER}, {'a' * 32: None}):
            self.write_config(self.config | {'projectRouters': malformed})
            with self.assertRaises(ValueError):
                self.load()


if __name__ == '__main__':
    unittest.main()
