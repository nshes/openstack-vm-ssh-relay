import importlib.util
from importlib.machinery import SourceFileLoader
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_loader('guest_proxy', SourceFileLoader('guest_proxy', str(ROOT / 'openstack-portal-guest-proxy')))
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)
ROUTER = '00000000-0000-4000-8000-000000000020'


class GuestProxyTest(unittest.TestCase):
    def setUp(self):
        self.config = {'networks': [ipaddress.ip_network('10.40.1.0/24')],
                       'reserved': {ipaddress.ip_address('10.40.1.2')}}
        self.interfaces = [{'ifname':'qr-fixture', 'addr_info':[{'family':'inet', 'local':'10.40.1.1', 'prefixlen':24}]}]

    def test_only_fixed_guest_proxy_command_is_accepted(self):
        self.assertEqual(('guest-proxy', ROUTER, ipaddress.ip_address('10.40.1.20')),
                         proxy.parse_command('guest-proxy '+ROUTER+' 10.40.1.20'))
        for command in ('sh', 'guest-proxy '+ROUTER+' 10.40.1.20 443',
                        'guest-proxy '+ROUTER+' 10.40.1.20; id', 'dns-records',
                        'guest-proxy '+ROUTER+' 10.40.1.20\n', 'guest-proxy ../x 10.40.1.20'):
            with self.assertRaises(proxy.Denied):
                proxy.parse_command(command)

    def test_target_requires_allowed_direct_guest_subnet_and_excludes_reserved(self):
        proxy.validate_target(self.config, ipaddress.ip_address('10.40.1.20'), self.interfaces)
        for target in ('127.0.0.1', '169.254.169.254', '10.40.1.0', '10.40.1.1', '10.40.1.2',
                       '10.40.1.255', '10.40.2.20', '224.0.0.1'):
            with self.assertRaises(proxy.Denied, msg=target):
                proxy.validate_target(self.config, ipaddress.ip_address(target), self.interfaces)
        for interfaces in ([], [{'ifname':'eth0', 'addr_info':self.interfaces[0]['addr_info']}],
                           [{'ifname':'qr-fixture', 'addr_info':[{'family':'inet', 'local':'10.40.1.1', 'prefixlen':16}]}]):
            with self.assertRaises(proxy.Denied):
                proxy.validate_target(self.config, ipaddress.ip_address('10.40.1.20'), interfaces)

    def test_config_requires_explicit_infrastructure_exclusions_and_private_subnets(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            valid = {'version':1, 'routers':{ROUTER:{'cidrs':['10.40.1.0/24'], 'reserved':['10.40.1.2']}},
                     'infrastructureCidrs':['10.200.0.0/16']}
            with patch.object(proxy, 'secure_root_path', side_effect=lambda path, **kw: path):
                path.write_text(json.dumps(valid))
                self.assertIn(ROUTER, proxy.load_proxy_config(path))
                for changes in ({'infrastructureCidrs':[]}, {'infrastructureCidrs':['10.40.0.0/16']},
                                {'routers':{ROUTER:{'cidrs':['0.0.0.0/0'], 'reserved':[]}}},
                                {'routers':{ROUTER:{'cidrs':['10.40.1.0/24'], 'reserved':['10.40.2.2']}}}):
                    path.write_text(json.dumps(valid | changes))
                    with self.assertRaises(proxy.Denied):
                        proxy.load_proxy_config(path)
                path.write_text('{"version":1,"version":1}')
                with self.assertRaises(proxy.Denied):
                    proxy.load_proxy_config(path)
            with self.assertRaises(proxy.Denied):
                proxy.secure_root_path(path, private=True)

    def test_privileges_drop_before_fixed_port_connect(self):
        events = []
        sock = unittest.mock.MagicMock()
        sock.connect.side_effect = lambda address: events.append(('connect', address))
        with patch.object(proxy, 'load_proxy_config', return_value={ROUTER:self.config}), \
             patch.object(proxy, 'open_router_namespace', return_value=123), \
             patch.object(proxy, 'set_network_namespace', side_effect=lambda fd: events.append(('setns',fd))), \
             patch.object(proxy.os, 'close'), \
             patch.object(proxy, 'router_interfaces', return_value=self.interfaces), \
             patch.object(proxy, 'drop_to_nobody', side_effect=lambda: events.append(('drop',))), \
             patch.object(proxy.socket, 'socket', return_value=sock), \
             patch.object(proxy, 'relay') as relay:
            proxy.run_guest_proxy(ROUTER, ipaddress.ip_address('10.40.1.20'))
            self.assertEqual([('setns',123), ('drop',), ('connect',('10.40.1.20',22))], events)
            relay.assert_called_once_with(sock)

    def test_relay_preserves_bytes_and_half_close_with_only_local_socketpair(self):
        left, right = socket.socketpair()
        input_read, input_write = os.pipe()
        output_read, output_write = os.pipe()
        errors = []
        def run():
            try:
                proxy.relay(left, input_read, output_write)
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            right.settimeout(2)
            os.write(input_write, b'client-ssh\x00\xff')
            os.close(input_write)
            input_write = None
            received = b''
            while True:
                part = right.recv(1024)
                if not part:
                    break
                received += part
            self.assertEqual(b'client-ssh\x00\xff', received)
            right.sendall(b'server-ssh\x00\xfe')
            right.shutdown(socket.SHUT_WR)
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertEqual([], errors)
            self.assertEqual(b'server-ssh\x00\xfe', os.read(output_read, 1024))
        finally:
            right.close()
            left.close()
            for fd in (input_read, input_write, output_read, output_write):
                if fd is not None:
                    os.close(fd)


if __name__ == '__main__':
    unittest.main()
