"""Route inventory and byte-relay checks without network access."""
import io
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from broker.openstack import route


PROJECT = 'a' * 32
SERVER_ID = '00000000-0000-4000-8000-000000000010'
ROUTER_ID = '00000000-0000-4000-8000-000000000020'
TARGET = '10.40.1.20'


class RouteTest(unittest.TestCase):
    def setUp(self):
        self.server = {
            'id': SERVER_ID,
            'project_id': PROJECT,
            'addresses': {'tenant': [TARGET]},
        }
        self.router = {'id': ROUTER_ID, 'project_id': PROJECT}

    def test_verify_returns_owned_canonical_ids(self):
        self.assertEqual((SERVER_ID, ROUTER_ID),
                         route.verify(PROJECT, TARGET, SERVER_ID, self.server, self.router))

    def test_verify_rejects_owner_and_identity_mismatches(self):
        cases = (
            ({**self.server, 'project_id': 'b' * 32}, self.router, SERVER_ID),
            (self.server, {**self.router, 'project_id': 'b' * 32}, SERVER_ID),
            (self.server, {**self.router, 'id': 'not-a-uuid'}, SERVER_ID),
            (self.server, self.router, ROUTER_ID),
        )
        for server, router_info, instance in cases:
            with self.subTest(server=server, router=router_info, instance=instance):
                with self.assertRaises(ValueError):
                    route.verify(PROJECT, TARGET, instance, server, router_info)

    def test_alias_is_accepted_only_when_enabled_and_uuid_still_matches(self):
        with self.assertRaises(ValueError):
            route.verify(PROJECT, TARGET, 'web-vm', self.server, self.router)
        self.assertEqual((SERVER_ID, ROUTER_ID), route.verify(
            PROJECT, TARGET, 'web-vm', self.server, self.router, alias=True))
        with self.assertRaises(ValueError):
            route.verify(PROJECT, TARGET, ROUTER_ID, self.server, self.router, alias=True)

    def test_address_inventory_requires_unambiguous_canonical_values(self):
        self.assertEqual([TARGET], list(route.addresses('tenant=10.40.1.20')))
        for entries in ('tenant=10.40.1.20=10.40.1.21', '=10.40.1.20',
                        {'tenant': TARGET}, 123):
            with self.subTest(entries=entries):
                with self.assertRaises(ValueError):
                    list(route.addresses(entries))
        for address in ('10.040.1.20', '10.40.1.20 '):
            with self.subTest(address=address):
                server = {**self.server, 'addresses': {'tenant': [address]}}
                with self.assertRaises(ValueError):
                    route.verify(PROJECT, TARGET, SERVER_ID, server, self.router)

    def test_raw_uses_private_ipv4_and_valid_timeout_only(self):
        with patch.object(route, 'relay') as relay:
            route.main(['raw', TARGET, '20'])
            relay.assert_called_once_with(TARGET, 20)

            for address, timeout in (('not-an-ip', '20'), ('8.8.8.8', '20'),
                                     ('127.0.0.1', '20'), (TARGET, '0'),
                                     (TARGET, '61'), (TARGET, 'not-a-number')):
                with self.subTest(address=address, timeout=timeout):
                    with self.assertRaises(ValueError):
                        route.main(['raw', address, timeout])
            relay.assert_called_once_with(TARGET, 20)

    def test_relay_transfers_bytes_and_cleans_up_fixed_ssh_socket(self):
        connection = Mock()
        connection.recv.side_effect = [b'remote bytes', b'']
        output = io.BytesIO()

        class InlineThread:
            def __init__(self, target, daemon):
                self.target = target
                self.daemon = daemon

            def start(self):
                self.target()

        with (patch.object(route.socket, 'create_connection', return_value=connection) as connect,
              patch.object(route.os, 'read', side_effect=[b'client bytes', b'']) as read,
              patch.object(route.threading, 'Thread', InlineThread),
              patch.object(route.sys, 'stdout', SimpleNamespace(buffer=output))):
            route.relay(TARGET, 9)

        connect.assert_called_once_with((TARGET, 22), timeout=9)
        connection.settimeout.assert_called_once_with(None)
        read.assert_has_calls([unittest.mock.call(0, 32768), unittest.mock.call(0, 32768)])
        connection.sendall.assert_called_once_with(b'client bytes')
        connection.shutdown.assert_called_once_with(route.socket.SHUT_WR)
        self.assertEqual(b'remote bytes', output.getvalue())
        connection.close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
