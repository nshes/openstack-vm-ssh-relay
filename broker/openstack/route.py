"""Shared Nova/Neutron inventory checks and SSH byte transport for trusted brokers."""
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import uuid


def addresses(entries):
    if isinstance(entries, dict):
        for values in entries.values():
            if not isinstance(values, list):
                raise ValueError
            for entry in values:
                yield entry['addr'] if isinstance(entry, dict) else entry
    elif isinstance(entries, str) and not any(c in entries for c in '\x00\r\n'):
        # Older OSC prints network=IP[, IP]. Labels and metadata never authorize a route.
        for group in entries.split(';'):
            network, values = group.split('=')
            if not network.strip() or ',' in network:
                raise ValueError
            for value in values.split(','):
                yield value.strip()
    else:
        raise ValueError


def canonical_id(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError
    return value


def verify(project, target, instance, server, router, *, alias=False):
    if not project or server['project_id'] != project or router['project_id'] != project:
        raise ValueError
    server_id = canonical_id(server['id'])
    router_id = canonical_id(router['id'])
    if not alias and instance != server_id:
        raise ValueError
    if alias:
        try:
            requested = uuid.UUID(instance)
        except ValueError:
            pass  # A name resolved by Nova. Always use the returned UUID for key policy.
        else:
            if str(requested) != server_id:
                raise ValueError
    found = False
    for value in addresses(server['addresses']):
        if not isinstance(value, str) or str(ipaddress.ip_address(value)) != value:
            raise ValueError
        found |= value == target
    if not found:
        raise ValueError
    return server_id, router_id


def relay(target, timeout, *, source=None, device=None):
    if source is None:
        connection = socket.create_connection((target, 22), timeout=timeout)
    else:
        # Overlapping tenants can have identical IPs. Never retry on a different NIC.
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            connection.settimeout(timeout)
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode('ascii') + b'\0')
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
            connection.bind((source, 0))
            connection.connect((target, 22))
        except BaseException:
            connection.close()
            raise
    # The gateway controls the lifetime of an established session.
    connection.settimeout(None)

    def send():
        try:
            while chunk := os.read(0, 32768):
                connection.sendall(chunk)
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            connection.close()

    try:
        threading.Thread(target=send, daemon=True).start()
        while chunk := connection.recv(32768):
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
    finally:
        connection.close()


def private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if (not address.is_private or address.is_loopback or address.is_link_local
            or address.is_unspecified or address.is_multicast):
        raise ValueError
    return str(address)


def main(args):
    if len(args) == 6 and args[0] in ('verify', 'verify-alias'):
        _, project, target, instance, server, router = args
        ipaddress.IPv4Address(target)
        print(*verify(project, target, instance, json.loads(server), json.loads(router),
                      alias=args[0] == 'verify-alias'))
    elif len(args) == 3 and args[0] == 'check':
        canonical_id(args[1])
        private_ipv4(args[2])
    elif (len(args) == 3 and args[0] == 'raw') or (len(args) == 5 and args[0] == 'ovn'):
        address = private_ipv4(args[1])
        timeout = int(args[2])
        if not 1 <= timeout <= 60:
            raise ValueError
        if args[0] == 'ovn':
            source, device = private_ipv4(args[3]), args[4]
            if (source == address or device == 'lo'
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', device)):
                raise ValueError
            relay(address, timeout, source=source, device=device)
        else:
            relay(address, timeout)
    else:
        raise ValueError


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (KeyError, TypeError, ValueError, OSError):
        sys.exit('SSH route unavailable')
