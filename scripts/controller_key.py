"""Generate one controller credential and its root-managed registry entry."""
import argparse
import hashlib
import json
import secrets
from panel_core.controller_credentials import SCOPES, policy
from panel_core.application_limits import parse_limits


def generate(scopes, expires='', networks=()):
    kid = secrets.token_hex(8)
    key = 'wgctl.' + kid + '.' + secrets.token_urlsafe(32)
    rows = {kid: {'digest': hashlib.sha256(key.encode()).hexdigest(),
                  'scopes': sorted(set(scopes)),
                  'limits': parse_limits(expires, ','.join(networks))}}
    policy(json.dumps(rows))
    return key, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', action='append', choices=sorted(SCOPES), default=[])
    parser.add_argument('--admin-bot', action='store_true', help='Dedicated actor-checked Telegram admin credential')
    parser.add_argument('--expires', default='', help='UTC expiration date YYYY-MM-DD')
    parser.add_argument('--network', action='append', default=[], help='Allowed client CIDR')
    args = parser.parse_args()
    try:
        from panel_core.telegram_security import BOT_SCOPES
        scopes = list(BOT_SCOPES) + args.scope if args.admin_bot else args.scope
        if not scopes: parser.error('Specify --scope or --admin-bot')
        key, rows = generate(scopes, args.expires, args.network)
    except ValueError as exc:
        parser.error(str(exc))
    print('Credential (copy securely; do not log):', key)
    print('Merge this entry into WG_CONTROLLER_API_CREDENTIALS (do not overwrite other entries):')
    print(json.dumps(rows, separators=(',', ':')))


if __name__ == '__main__':
    main()
