#!/usr/bin/env python3
"""Offline dependency inventory; does not install packages or claim advisory coverage."""
import importlib.metadata as md
import json
import re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def lock_inventory(path, version=md.version):
    rows=[]
    for line in path.read_text().splitlines():
        m=re.match(r'^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(==|>=|~=|>|<=|<)([^\s\\;]+)',line)
        if not m:continue
        name,op,expected=m.groups()
        try:installed=version(name)
        except md.PackageNotFoundError:installed=None
        rows.append({'name':name,'requirement':op+expected,'installed':installed,
                     'state':'not installed' if installed is None else 'matches pin' if op=='==' and installed==expected else 'differs from pin' if op=='==' else 'range requires review'})
    return rows

def main():
    print(json.dumps({'panel':lock_inventory(ROOT/'requirements.txt'),'postgres':lock_inventory(ROOT/'requirements-postgres.txt'),
        'agent':lock_inventory(ROOT/'agent/requirements.txt'), 'advisory_scan':'not performed',
        'note':'Agent versions refer to the current Python environment, not live remote hosts. Use a disposable release environment and an up-to-date advisory scanner; do not install scanner dependencies into a live panel venv.'},indent=2))

if __name__=='__main__':main()
