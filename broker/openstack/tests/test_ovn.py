import json
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import broker_policy as policy

PROJECT = 'a' * 32
ROUTER, NETWORK, SUBNET, RELAY, HOST, GUEST, INSTANCE, OTHER = (
    str(UUID(int=i)) for i in range(1, 9))
SOURCE, TARGET = '10.40.1.10', '10.40.1.20'
MAC = 'fa:16:3e:01:02:03'
CONFIG = policy.DEFAULTS | {'projectRouters': {PROJECT: ROUTER}, 'ovnRelayPorts': {ROUTER: RELAY}}
ROUTER_INFO = {'id': ROUTER, 'project_id': PROJECT, 'interfaces_info': [
    {'port_id': OTHER, 'subnet_id': SUBNET, 'ip_address': '10.40.1.1'}]}
RELAY_PORT = {'id': RELAY, 'project_id': PROJECT, 'network_id': NETWORK, 'status': 'ACTIVE',
              'device_owner': 'compute:nova', 'device_id': HOST, 'mac_address': MAC,
              'fixed_ips': [{'ip_address': SOURCE, 'subnet_id': SUBNET}]}
GUEST_PORT = RELAY_PORT | {'id': GUEST, 'device_id': INSTANCE, 'mac_address': 'fa:16:3e:01:02:04',
                           'fixed_ips': [{'ip_address': TARGET, 'subnet_id': SUBNET}]}
LOCAL = {'family': 'inet', 'local': SOURCE, 'prefixlen': 24}
LINK = {'ifname': 'ens7', 'address': MAC, 'flags': ['UP', 'LOWER_UP'], 'addr_info': [LOCAL]}
PATH = {'dst': TARGET, 'from': SOURCE, 'dev': 'ens7'}


class OvnTest(unittest.TestCase):
    def command(self, *, router=ROUTER_INFO, relay=RELAY_PORT, guest=GUEST_PORT,
                rows=({'ID': GUEST},), links=(LINK,), paths=(PATH,)):
        with patch.object(policy, 'run_json', side_effect=[relay, list(rows), guest,
                                                          list(links), list(paths)]) as run:
            result = policy.transport_command(CONFIG, PROJECT, router, TARGET, INSTANCE, '17')
        return shlex.split(result), [call.args for call in run.call_args_list]

    def test_verified_attachment_selects_local_source_and_device(self):
        command, calls = self.command()
        self.assertEqual(['/usr/bin/python3', '-I', str(ROOT / 'route.py'),
                          'ovn', TARGET, '17', SOURCE, 'ens7'], command)
        cli = CONFIG['openstack']
        relay, query, guest, links, path = calls
        for args, port in ((relay, RELAY), (guest, GUEST)):
            self.assertEqual((cli, 'port', 'show', port, '-f', 'json'), args[:6])
            self.assertEqual(set(RELAY_PORT), set(args[7::2]))
        self.assertEqual((cli, 'port', 'list', '--network', NETWORK, '--device-id', INSTANCE,
                          '--fixed-ip', 'ip-address=' + TARGET, '-f', 'json', '-c', 'ID'), query)
        self.assertEqual(('/usr/sbin/ip', '-j', 'address', 'show'), links)
        self.assertEqual(('/usr/sbin/ip', '-j', '-4', 'route', 'get', TARGET,
                          'from', SOURCE, 'oif', 'ens7'), path)

    def test_rejects_unverified_ports(self):
        for name, port, wrong_device in [('relay', RELAY_PORT, INSTANCE), ('guest', GUEST_PORT, HOST)]:
            for change in ({'id': OTHER}, {'device_id': wrong_device}, {'project_id': 'b' * 32},
                           {'device_owner': 'network:dhcp'}, {'status': 'DOWN'}, {'network_id': OTHER},
                           {'fixed_ips': []}, {'fixed_ips': [port['fixed_ips'][0] | {'subnet_id': OTHER}]}):
                with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                    self.command(**{name: port | change})
        for rows in ([], [{'ID': GUEST}, {'ID': OTHER}], [{'ID': 'invalid'}], [{'id': GUEST}]):
            with self.subTest(rows=rows), self.assertRaises((KeyError, ValueError)):
                self.command(rows=rows)

    def test_requires_same_router_subnet_and_exact_ip_pair(self):
        for change in ({'id': OTHER}, {'project_id': 'b'*32}, {'interfaces_info': []}, {'interfaces_info': [{'subnet_id': OTHER}]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.command(router=ROUTER_INFO | change)
        addresses = [{'subnet_id': OTHER, 'ip_address': TARGET},
                     {'subnet_id': SUBNET, 'ip_address': '10.40.1.11'}]
        with self.assertRaises(ValueError):
            self.command(guest=GUEST_PORT | {'fixed_ips': addresses})
        with self.assertRaises(ValueError):
            self.command(relay=RELAY_PORT | {'fixed_ips': addresses})

    def test_requires_unique_up_interface_and_direct_nonlocal_route(self):
        for links in ([], [LINK, LINK], [LINK | {'address': GUEST_PORT['mac_address']}],
                      [LINK | {'flags': []}], [LINK | {'addr_info': [LOCAL | {'prefixlen': 28}]}],
                      [LINK | {'addr_info': [LOCAL | {'local': '10.40.1.11'}]}],
                      [LINK, {'addr_info': [LOCAL | {'local': TARGET}]}]):
            with self.subTest(links=links), self.assertRaises(ValueError):
                self.command(links=links)
        for paths in ([], [PATH, PATH], [PATH | {'gateway': '10.40.1.1'}], [PATH | {'type': 'local'}],
                      [PATH | {'dev': 'ens8'}], [PATH | {'from': TARGET}], [PATH | {'dst': SOURCE}]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                self.command(paths=paths)

    def test_only_dedicated_ports_on_approved_routers(self):
        proxy = {'host': '192.0.2.10', 'user': 'root', 'privateKey': '/key', 'knownHosts': '/known'}
        with (tempfile.TemporaryDirectory() as root,
              patch.object(policy, 'CONFIG', Path(root) / 'broker.json'),
              patch.object(policy, 'secure_root_path'), patch.object(policy.os, 'access', return_value=True)):
            policy.CONFIG.write_text(json.dumps(CONFIG))
            self.assertEqual(CONFIG, policy.load_config())
            for change in ({'ovnRelayPorts': []}, {'ovnRelayPorts': {ROUTER: 'invalid'}},
                           {'ovnRelayPorts': {OTHER: RELAY}}, {'routerSshProxies': {ROUTER: proxy}},
                           {'projectRouters': {PROJECT: ROUTER, 'b' * 32: OTHER},
                            'ovnRelayPorts': {ROUTER: RELAY, OTHER: RELAY}}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    policy.CONFIG.write_text(json.dumps(CONFIG | change))
                    policy.load_config()
