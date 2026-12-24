#!/usr/bin/env python3
"""Print the install plan, or copy a review tree under --destdir. Never activate it."""
import argparse
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent
FILES = {
    'openstack-vm-ssh-broker': ('usr/local/sbin/openstack-vm-ssh-broker', 0o755),
    'openstack-vm-ssh-host-key': ('usr/local/sbin/openstack-vm-ssh-host-key', 0o755),
    'openstack-vm-enroll-instance-host-key': ('usr/local/sbin/openstack-vm-enroll-instance-host-key', 0o755),
    'openstack-vm-guest-proxy': ('usr/local/sbin/openstack-vm-guest-proxy', 0o755),
    'route.py': ('usr/local/libexec/openstack-vm-ssh/route.py', 0o644),
    'broker_policy.py': ('usr/local/libexec/openstack-vm-ssh/broker_policy.py', 0o644),
    'examples/broker.json': ('etc/openstack-vm-ssh/broker.json.example', 0o600),
    'examples/router-proxy.json': ('etc/openstack-vm-ssh/router-proxy.json.example', 0o600),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destdir', type=Path, help='new, absent local staging directory; no live filesystem root')
    args = parser.parse_args()
    if args.destdir:
        destination = args.destdir.absolute()
        # Refuse existing paths, including symlinks; staging never overwrites live files.
        if destination.exists() or destination.is_symlink():
            parser.error('--destdir must not exist')
        destination.mkdir(mode=0o700)
        try:
            for source, (target, mode) in FILES.items():
                path = destination / target
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / source, path)
                path.chmod(mode)
        except BaseException:
            shutil.rmtree(destination)
            raise
    print(json.dumps({'staged': bool(args.destdir), 'requiredLiveOwner': 'root:root',
                      'files': [{'source': source, 'target': '/' + target, 'mode': oct(mode)}
                                for source, (target, mode) in FILES.items()]}, indent=2))


if __name__ == '__main__':
    main()
