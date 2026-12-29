#!/usr/bin/env python3
"""Offline private-state verification or repair; not a penetration test."""
import argparse
import json
from pathlib import Path
try:
    from scripts.permission_policy import repair_private, secure_standard_network_configs
    from scripts.security_state import apply
except ModuleNotFoundError:
    from permission_policy import repair_private, secure_standard_network_configs
    from security_state import apply


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check','repair'))
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--network', choices=('/etc/wireguard','/etc/amnezia/amneziawg'), action='append', default=[])
    args = parser.parse_args()
    if args.action == 'check' and args.network:
        parser.error('--network is an explicit repair option only.')
    try:
        root = args.root.absolute()
        if not all((root/name).is_file() for name in ('VERSION','app.py','wg.py','requirements.txt')):
            raise ValueError('Not a controller installation.')
        result = repair_private(root, check=True) if args.action == 'check' else apply(root)
        if args.network:
            result['network_mode_changes'] = sum(secure_standard_network_configs(Path(path)) for path in args.network)
        print(json.dumps(result, indent=2))
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, 'Private-state maintenance refused: '+str(exc)+'\n')


if __name__ == '__main__':
    main()
