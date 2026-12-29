#!/usr/bin/env python3
"""Run source and offline regression validation; not a production certification."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SECURITY_SUITES = ('security_permissions_check.py', 'security_root_services_check.py', 'security_web_security_check.py', 'security_api_authorization_check.py', 'security_telegram_security_check.py', 'security_network_security_check.py', 'security_credential_security_check.py', 'security_backup_security_check.py', 'security_major_upgrade_check.py', 'security_release_security_check.py', 'security_automatic_upgrade_check.py', 'security_legacy_upgrade_check.py', 'security_legacy_services_check.py', 'security_credential_broker_check.py', 'security_content_service_compat_check.py', 'security_upgrade_reliability_check.py')

def run(require_no_skips=False):
    suites=[]
    for path in [ROOT/'tests'/name for name in SECURITY_SUITES]:
        result=subprocess.run([sys.executable,'-B',str(path)],cwd=ROOT,text=True,capture_output=True,timeout=300)
        report=result.stdout+'\n'+result.stderr
        total=re.search(r'Ran (\d+) tests?',report)
        skipped=re.search(r'skipped=(\d+)',report)
        if result.returncode or not total or not re.search(r'(?m)^OK(?: \(|$)',report):
            print(report,file=sys.stderr);raise RuntimeError('Regression suite failed: '+path.name)
        n=int(total[1]); s=int(skipped[1]) if skipped else 0
        suites.append(dict(suite=path.name,passed=n-s,skipped=s,failed=0))
    validator=subprocess.run([sys.executable,'-B',str(ROOT/'scripts/validate_release.py'),'--js-names'],cwd=ROOT,text=True,capture_output=True,timeout=300)
    if validator.returncode:
        print(validator.stdout+validator.stderr,file=sys.stderr);raise RuntimeError('Source validation failed.')
    counts=dict(passed=sum(s['passed'] for s in suites),skipped=sum(s['skipped'] for s in suites),failed=0)
    result={'version':(ROOT/'VERSION').read_text().strip(),'status':'offline-validation-only','suites':suites,'totals':counts,'source_validation':validator.stdout.strip().splitlines(), 'live_production_certified':False,'dependency_advisory_scan':'not performed by this script'}
    print(json.dumps(result,indent=2))
    if require_no_skips and counts['skipped']:
        raise RuntimeError('Integration test skips remain; runtime evidence required.')
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--require-no-skips',action='store_true');args=p.parse_args()
    run(args.require_no_skips)
