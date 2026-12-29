#!/usr/bin/env python3
"""Generate a node-scoped credential locally; does not modify the node or controller."""
import argparse
import hashlib
import json
import secrets
from agent.node_security import SCOPES


def generate(scopes):
    scopes = sorted(set(scopes))
    if not scopes or not set(scopes) <= SCOPES:
        raise ValueError('Select valid node scopes.')
    secret = 'wgn_' + secrets.token_urlsafe(32)
    return secret, {hashlib.sha256(secret.encode()).hexdigest(): scopes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', action='append', choices=sorted(SCOPES), required=True)
    args = parser.parse_args()
    secret, registry = generate(args.scope)
    print('Secret (store privately on the authorized controller/client):', secret)
    print('Merge into the private node WG_NODE_CREDENTIALS JSON:', json.dumps(registry, separators=(',', ':')))


if __name__ == '__main__':
    main()
