#!/usr/bin/env python3
"""Offline native node/controller WG configuration metadata inspection and repair.

Run only on a reviewed host. Metadata repair does not authenticate file contents.
Does not restart, reload, change addresses, rewrite keys, or modify the database.
"""
import argparse
import json
import os
from pathlib import Path
from agent.network_security import directory_fd, check_fd, _existing
from scripts.permission_policy import secure_standard_network_configs

STANDARD = ('/etc/wireguard', '/etc/amnezia/amneziawg')


def inspect(path):
    root = Path(path)
    if not root.exists() and not root.is_symlink():
        return {'exists': False, 'files': 0, 'non_private': 0}
    with directory_fd(root) as fd:
        non_private = int(os.fstat(fd).st_mode & 0o777 != 0o700)
        count = 0
        for name in sorted(os.listdir(fd)):
            if not name.endswith('.conf'):
                continue
            child = _existing(fd, name)
            try:
                st = check_fd(child)
                count += 1
                non_private += int(st.st_mode & 0o777 != 0o600)
            finally:
                os.close(child)
    return {'exists': True, 'files': count, 'non_private': non_private}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('check', 'repair'))
    p.add_argument('--directory', choices=STANDARD, required=True)
    p.add_argument('--reviewed', action='store_true', help='Confirm trusted configuration contents before permission repair')
    args = p.parse_args()
    if os.geteuid() != 0:
        p.error('Run as root on the reviewed controller or node.')
    try:
        if args.action == 'repair':
            if not args.reviewed:
                p.error('Review legacy configurations and hooks before using --reviewed.')
            changed = secure_standard_network_configs(Path(args.directory))
            print(json.dumps({'changed': changed, **inspect(args.directory)}))
        else:
            print(json.dumps(inspect(args.directory)))
    except (OSError, RuntimeError, ValueError) as exc:
        p.exit(1, 'Network permission operation refused: '+str(exc)+'\n')

if __name__ == '__main__':
    main()
