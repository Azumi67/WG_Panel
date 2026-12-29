#!/usr/bin/env python3
"""Read-only host checks and optional admin Telegram bot confinement preview.

Only the explicit repair-source-dirs action changes fixed directory and private file modes. No service or ownership changes.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from panel_core.host_security import inspect_host


def admin_bot_profile(root):
    from scripts.root_service_policy import directives
    return '# Root administrator bot profile; review before migration.\n[Service]\n'+directives('bot',root)+'\n'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('check','audit','preview-admin-bot','host-plan','repair-source-dirs'))
    parser.add_argument('--confirm',help='Exact review plan digest for repair-source-dirs')
    args=parser.parse_args()
    if args.action=='check':
        result=inspect_host(ROOT,ROOT/'instance')
        print(json.dumps(result,indent=2))
        print('Read-only metadata check; this process is not necessarily the running web service.')
    elif args.action=='audit':
        from panel_core.privilege_inventory import audit
        print(json.dumps(audit(ROOT),indent=2))
    elif args.action in ('host-plan','repair-source-dirs'):
        from panel_core.host_maintenance import native_review, native_repair
        try:
            if args.action=='host-plan': result=native_review(ROOT,ROOT/'instance')
            else:
                if not args.confirm: parser.error('Review host-plan and supply --confirm DIGEST.')
                result=native_repair(ROOT,ROOT/'instance',args.confirm)
            print(json.dumps(result,indent=2))
        except (OSError,ValueError,RuntimeError) as exc:parser.error(str(exc))
    else:
        try: print(admin_bot_profile(ROOT))
        except ValueError as exc:parser.error(str(exc))
        print('# Preview only. No configuration was written.')

if __name__=='__main__':main()
