import datetime as dt
import json
import tempfile
import uuid
from pathlib import Path
import unittest
from unittest.mock import patch
import guest_key_lease as guest
from test_guest_key_lease import key


class ProviderAdapterTest(unittest.TestCase):
    def test_openstack_compatible_default(self):
        self.assertEqual('/var/lib/cloud/data/instance-id', guest.provider_config({})['identity_file'])
        self.assertEqual('/api/v2/instances/{instance}/ssh-key-leases/{digest}', guest.provider_config({})['lease_path'])

    def test_second_provider_opaque_identity_and_lease_path(self):
        with tempfile.TemporaryDirectory() as directory:
            identity = Path(directory) / 'id'
            identity.write_text('vm-lab_42\n')
            adapter = {'identity_file': str(identity), 'identity_format': 'opaque',
                       'lease_path': '/v1/machines/{instance}/keys/{digest}'}
            self.assertEqual(adapter, guest.provider_config({'provider': adapter}))
            with patch.object(guest, 'trusted_file'):
                self.assertEqual('vm-lab_42', guest.instance_identity(adapter))
                identity.write_text('../../admin')
                with self.assertRaises(ValueError):
                    guest.instance_identity(adapter)
            with patch.object(guest.urllib.request, 'build_opener') as build:
                build.return_value.open.side_effect = ValueError('offline fixture')
                with self.assertRaises(ValueError):
                    guest.lookup('https://lease.example.invalid', 'vm-lab_42', 'a' * 64, adapter['lease_path'])
                url = build.return_value.open.call_args.args[0].full_url
                self.assertEqual('https://lease.example.invalid/v1/machines/vm-lab_42/keys/' + 'a' * 64, url)

    def test_authorize_wires_custom_adapter_to_unchanged_guest_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity, config = root / 'id', root / 'config.json'
            identity.write_text('machine-42')
            adapter = dict(guest.OPENSTACK, identity_file=str(identity), identity_format='opaque',
                           lease_path='/v1/{instance}/leases/{digest}')
            config.write_text(json.dumps({'origin': 'https://lease.example.invalid',
                                          'username': 'ubuntu', 'provider': adapter}))
            now = 1800000000
            lease = {'grantId': str(uuid.uuid4()), 'username': 'ubuntu',
                     'expiresAt': dt.datetime.fromtimestamp(now + 30, dt.timezone.utc).isoformat()}
            with patch.object(guest, 'CONFIG', config), patch.object(guest, 'trusted_file'), \
                    patch.object(guest, 'sshd_identity', return_value='boot:pid:ticks'), \
                    patch.object(guest.time, 'time', return_value=now), \
                    patch.object(guest, 'bind') as bind, patch.object(guest, 'lookup', return_value=lease) as lookup:
                result = guest.authorize('ubuntu', 'ssh-ed25519', key(), '192.0.2.1 1234 192.0.2.2 22')
                self.assertTrue(result.startswith('restrict,expiry-time="'))
                self.assertTrue(result.endswith('ssh-ed25519 ' + key()))
                lookup.assert_called_once_with('https://lease.example.invalid', 'machine-42',
                                               guest.public_key('ssh-ed25519', key()), adapter['lease_path'])
                self.assertEqual('boot:pid:ticks', bind.call_args.args[4])

    def test_adapter_cannot_escape_fixed_origin(self):
        for path in ('//evil/{instance}/{digest}', '/../../{instance}/{digest}',
                     '/{instance}/{digest}?url=evil', '/{instance}/{digest}/{other}'):
            with self.assertRaises(ValueError):
                guest.provider_config({'provider': dict(guest.OPENSTACK, lease_path=path)})
