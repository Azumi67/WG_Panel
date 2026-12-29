"""Peer scope helpers. No database or private-key access on host."""
import ipaddress
import re
from pathlib import Path
import shutil
import stat
import subprocess
import json

KEY = re.compile(r'[A-Za-z0-9+/]{43}=')
NAME = re.compile(r'[A-Za-z0-9_.-]{1,15}')


def tool_for(device, base):
    n = device['name']
    if not NAME.fullmatch(n):
        raise ValueError('Invalid tunnel name')
    if device['protocol'] == 'WG':
        return 'wg'
    root = Path('/opt/wgpanel/amneziawg')
    record = root/'interfaces'/n/'config.json'
    if record.exists():
        def trusted(p, directory=False):
            info = p.lstat()
            return info.st_uid == 0 and not info.st_mode & 0o022 and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
        if not all(trusted(p, True) for p in (Path('/opt'), root.parent, root, root/'interfaces', record.parent)) or not trusted(record):
            raise RuntimeError('Unsafe AWG inventory')
        data = json.loads(record.read_text())
        gen = data.get('generation')
        if data.get('name') != n or gen not in ('2.0','3.1'):
            raise RuntimeError('Unsupported AWG generation')
        binary = root/gen/'bin'/'awg'
        if not all(trusted(p, True) for p in (root/gen, binary.parent)) or not trusted(binary):
            raise RuntimeError('Unsafe AWG executable')
        return str(binary)
    if shutil.which('awg'):
        return 'awg'
    raise RuntimeError('AWG runtime unavailable')


def inventory(device, base):
    """Only exact host routes are eligible; reject overlapping AllowedIPs."""
    result = base.run([tool_for(device, base), 'show', device['name'], 'allowed-ips'], timeout=8)
    entries = []
    lines=result.stdout.splitlines()
    if len(lines)>1024: raise ValueError('Peer-scoped protection supports at most 1024 runtime peers per interface')
    for line in lines:
        fields = line.replace(',', ' ').split()
        if not fields or not KEY.fullmatch(fields[0]):
            raise RuntimeError('Unexpected peer runtime inventory')
        networks = []
        for value in fields[1:]:
            if value == '(none)':
                continue
            networks.append(ipaddress.ip_network(value, strict=True))
        entries.append((fields[0], networks))
    if sum(len(n) for _,n in entries)>2048: raise ValueError('Too many runtime source routes for safe peer-scoped protection')
    
    candidates = []
    for key, nets in entries:
        if not nets or any(n.prefixlen != n.max_prefixlen for n in nets):
            continue
        if any(('inet' if n.version == 4 else 'inet6') not in device['families'] for n in nets):
            continue
        if any(n.version == m.version and n.overlaps(m) for n in nets for k, other in entries if k != key for m in other):
            continue
        candidates.append({'interface':device['name'], 'public_key':key,'addresses':sorted({str(n.network_address) for n in nets})})
    return sorted(candidates, key=lambda x:x['public_key'])


def normalize(raw, devices, base, cache):
    scope = raw.get('scope','interface')
    if scope not in ('interface','peer'):
        raise ValueError('Unknown protection scope')
    if scope == 'interface':
        if raw.get('peers'):
            raise ValueError('Peer selectors require peer scope')
        return scope, []
    selected = raw.get('peers')
    if not isinstance(selected,list) or not 1 <= len(selected) <= 128:
        raise ValueError('Select 1–128 active peers per profile')
    by_name = {d['name']:d for d in devices}
    resolved, seen = [], set()
    for item in selected:
        if not isinstance(item,dict) or not isinstance(item.get('interface'),str) or not isinstance(item.get('public_key'),str):
            raise ValueError('Invalid peer selector')
        name,key = item['interface'],item['public_key']
        if name not in by_name or not KEY.fullmatch(key) or (name,key) in seen:
            raise ValueError('Unknown or duplicate peer selector')
        seen.add((name,key))
        if name not in cache:
            cache[name] = inventory(by_name[name],base)
        match = next((p for p in cache[name] if p['public_key']==key),None)
        if not match:
            raise ValueError('Peer not active or source routes not eligible; refresh inventory')
        if 'addresses' in item and item['addresses'] != match['addresses']:
            raise ValueError('Peer source addresses changed; select the peer again')
        resolved.append(match)
    if set(by_name) != {p['interface'] for p in resolved}:
        raise ValueError('Peer scope interfaces must match selected peers')
    return scope, sorted(resolved,key=lambda p:(p['interface'],p['public_key']))


def matches(profile, name, family):
    """Produce source expressions for selected peers, or whole-interface match."""
    if profile.get('scope','interface') == 'interface':
        return ['']
    out = []
    for peer in profile.get('peers',[]):
        if peer['interface'] != name:
            continue
        for value in peer['addresses']:
            ip = ipaddress.ip_address(value)
            if ip.version == (4 if family == 'inet' else 6):
                out.append(f'{"ip" if ip.version == 4 else "ip6"} saddr {ip} ')
    return sorted(set(out))
