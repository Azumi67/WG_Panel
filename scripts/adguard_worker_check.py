#!/usr/bin/env python3
"""Read-only by default. Restart existing native services only on explicit request."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def compat_module():
    spec = importlib.util.spec_from_file_location('adguard_runtime_check', ROOT/'reseller_portal'/'worker_compat.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--restart', action='store_true', help='Coordinated restart of existing active native services after maintenance preparation')
    args=parser.parse_args()
    compat=compat_module()
    if args.restart:
        if os.geteuid()!=0: parser.error('--restart requires root')
        if os.environ.get('WG_CONTAINER_ROLE') or Path('/.dockerenv').exists():
            parser.error('Use Compose rebuild/recreate in container installations.')
        
        
        import deployment as deploy
        with deploy.deployment_lock(ROOT):
            services=deploy.discover_services(ROOT,'panel')
            if 'wg-provision.service' not in services:
                raise RuntimeError('Dedicated provision service is not active. Review existing worker configuration first.')
            print('Restarting existing active services: '+', '.join(services),flush=True)
            
            
            started=time.time()
            try:
                deploy.stop_services(services)
                deploy.start_services(ROOT,services)
            except Exception:
                print('Restart did not verify. Attempting to start the previously active services.',file=sys.stderr)
                for unit in services:
                    try: deploy.systemctl('start',unit,timeout=120)
                    except Exception: print('Could not start '+unit,file=sys.stderr)
                raise
            result=compat.status(ROOT/'instance',not_before=started)
    else:
        result=compat.status(ROOT/'instance')
    print(json.dumps({'expected_release':compat.RELEASE,'expected_fingerprint':compat.LOADED_FINGERPRINT[:12],**result},indent=2))
    return 0 if result['ready'] else 1


if __name__=='__main__':
    try: raise SystemExit(main())
    except (OSError,RuntimeError) as exc:
        print(str(exc),file=sys.stderr);raise SystemExit(2)
