#!/usr/bin/env python3
"""Fixed native administrator-bot migration and recovery utility."""
import argparse
import json
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from panel_core.bot_migration import execute,status,diagnose,source_check

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('status','preflight','source-check','rollback'));a=p.parse_args()
    if a.action=='status':print(json.dumps(status(ROOT,ROOT/'instance'),indent=2));return 0
    if a.action=='source-check':
        result=source_check();print(json.dumps(result,indent=2));return 0 if result['ready'] else 1
    if a.action=='preflight':
        result=diagnose();print(json.dumps(result,indent=2));return 0 if result['ready'] else 1
    try:execute(a.action)
    except (OSError,RuntimeError,ValueError):print('Migration did not complete. Inspect status before retrying.',file=sys.stderr);return 1
    print(json.dumps(status(ROOT,ROOT/'instance'),indent=2));return 0
if __name__=='__main__':raise SystemExit(main())
