#!/usr/bin/env python3
"""Shared host inventory, locking and DNS health helpers. Not a standalone controller."""
import contextlib
import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import stat
import tempfile
import subprocess
import sys
import time

ROOT = Path('/var/lib/wgpanel-content-protection')
STATE = ROOT / 'state.json'
TABLE = 'wgpanel_dns_protection'
PORT = 1053
SERVICE = None
TIMER = 'wgpanel-content-watchdog.timer'
PRESETS = {'custom': ['1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001'],
           'security': ['1.1.1.2', '1.0.0.2', '2606:4700:4700::1112', '2606:4700:4700::1002'],
           'family': ['1.1.1.3', '1.0.0.3', '2606:4700:4700::1113', '2606:4700:4700::1003']}
PROBE = 'wgpanel-probe.invalid'


DOH_ENDPOINTS = {
    'inet': ('1.1.1.1','1.0.0.1','1.1.1.2','1.0.0.2','1.1.1.3','1.0.0.3',
             '162.159.61.3','172.64.41.3','8.8.8.8','8.8.4.4','9.9.9.9','149.112.112.112'),
    'inet6': ('2606:4700:4700::1111','2606:4700:4700::1001','2606:4700:4700::1112',
              '2606:4700:4700::1002','2606:4700:4700::1113','2606:4700:4700::1003',
              '2001:4860:4860::8888','2001:4860:4860::8844','2620:fe::fe','2620:fe::9'),
}
DOH_HOSTS = ('chrome.cloudflare-dns.com','cloudflare-dns.com','one.one.one.one',
             'security.cloudflare-dns.com','family.cloudflare-dns.com','dns.google','dns.quad9.net')


def run(args, *, data=None, timeout=12, check=True):
    p = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError((p.stderr.strip() or p.stdout.strip() or f'{Path(args[0]).name} failed (exit {p.returncode})').strip()[:600])
    return p


def atomic(path, data):
    tmp = path.with_suffix('.tmp')
    with open(tmp, 'w', encoding='utf-8') as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {'active': None, 'pending': None, 'message': 'Not enabled'}


def save(state):
    atomic(STATE, json.dumps(state, indent=2))


class HostBusy(RuntimeError):
    """The operation has not acquired the host lock; no write has started."""


@contextlib.contextmanager
def locked(wait=10):
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid != 0 or ROOT.stat().st_mode & 0o077:
        raise RuntimeError('Unsafe state directory permissions')
    with open(ROOT / 'lock', 'a') as f:
        
        
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES): raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise HostBusy('Host is checking protection or processing another request. Try again shortly.') from exc
                time.sleep(min(.15, remaining))
        yield


def domain(value):
    value = str(value).strip().rstrip('.').lower().encode('idna').decode('ascii')
    if len(value) > 253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value):
        raise ValueError('Enter a valid domain name, not a URL or wildcard')
    if any(value == x or x.endswith('.'+value) or value.endswith('.'+x) for x in (PROBE,'malware.testcategory.com','nudity.testcategory.com','example.com')):
        raise ValueError('Reserved diagnostic domain')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError('Use a domain, not an IP address')


def inventory():
    names = {}
    for tool, protocol in [('wg', 'WG'), ('awg', 'AWG')]:
        if shutil.which(tool):
            p = run([tool, 'show', 'interfaces'], check=False)
            if p.returncode == 0:
                
                for n in p.stdout.split():
                    if re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', n) and run([tool,'show',n,'listen-port'],check=False).returncode==0:
                        names[n]=protocol
    
    
    base=Path('/opt/wgpanel/amneziawg')
    def trusted(path, directory=False):
        try:
            i=path.lstat()
            return i.st_uid==0 and not i.st_mode&0o022 and (stat.S_ISDIR(i.st_mode) if directory else stat.S_ISREG(i.st_mode))
        except OSError:
            return False
    records=base/'interfaces'
    if all(trusted(x,True) for x in (Path('/opt'),base.parent,base,records)) and not (records/'.recovery-in-progress').exists():
        for folder in records.iterdir():
            n=folder.name; rec=folder/'config.json'
            if not re.fullmatch(r'awg[a-z0-9_-]{1,11}',n) or not trusted(folder,True) or not trusted(rec):
                continue
            try:
                data=json.loads(rec.read_text()); gen=data.get('generation')
                if data.get('name')!=n or gen not in ('2.0','3.1'):
                    continue
                binary=base/gen/'bin'/'awg'
                if all(trusted(x,True) for x in (base/gen,base/gen/'bin')) and trusted(binary) and run([str(binary),'show',n,'listen-port'],check=False).returncode==0:
                    names[n]='AWG'
            except (ValueError,OSError,subprocess.SubprocessError):
                continue
    addresses = json.loads(run(['ip', '-j', 'address', 'show']).stdout)
    result = []
    for item in addresses:
        n = item.get('ifname')
        if n not in names:
            continue
        families = sorted({a['family'] for a in item.get('addr_info', []) if a.get('family') in ('inet', 'inet6') and a.get('scope') == 'global' and 'tentative' not in a.get('flags', [])})
        if families:
            result.append({'name': n, 'protocol': names[n], 'families': families})
    return sorted(result, key=lambda x: x['name'])


def normalize(data, devices):
    if not isinstance(data, dict) or data.get('preset') not in PRESETS:
        raise ValueError('Select a supported protection preset')
    names = data.get('interfaces')
    if not isinstance(names, list) or not names or len(names) > 64 or not all(isinstance(n, str) for n in names):
        raise ValueError('Select one or more local tunnel interfaces')
    by_name = {x['name']: x for x in devices}
    if any(n not in by_name for n in names):
        raise ValueError('A selected tunnel is unavailable or has no usable address')
    def domains(key):
        values = data.get(key, [])
        if not isinstance(values, list) or len(values) > 250 or not all(isinstance(x, str) and len(x) <= 253 for x in values):
            raise ValueError('At most 250 domain names per list')
        return sorted(set(domain(x) for x in values))
    blocked, allowed = domains('blocked'), domains('allowed')
    
    blocked = [d for d in blocked if d not in allowed]
    if any(b.endswith('.'+a) or a.endswith('.'+b) for b in blocked for a in allowed):
        raise ValueError('Overlapping blocked/allowed domain suffixes are not supported in this version')
    return {'preset': data['preset'], 'interfaces': sorted(set(names)), 'devices': [by_name[n] for n in sorted(set(names))], 'blocked': blocked, 'allowed': allowed}


def nft_table():
    p = run(['nft', '-j', 'list', 'tables'])
    return any(x.get('table', {}).get('family') == 'inet' and x['table'].get('name') == TABLE for x in json.loads(p.stdout)['nftables'])


def nat_prerouting_report(rules, opaque_proof=None):
    """Classify NAT hooks without comparing nft's version-dependent FIB JSON.

    The Docker exception is limited to one match/counter-only rule ending in
    a jump to an empty regular chain in the same family/table. No packet
    translation, verdict or mutation is accepted. An opaque xt statement
    requires independent exact native-text evidence for the entire chain.
    """
    chains, entries = {}, {}
    for item in rules:
        if 'chain' in item:
            c = item['chain']
            chains[(c.get('family'), c.get('table'), c.get('name'))] = c
        elif 'rule' in item:
            r = item['rule']
            entries.setdefault((r.get('family'), r.get('table'), r.get('chain')), []).append(r)
    report = []
    for key, chain in sorted(chains.items()):
        family, table, name = key
        if chain.get('hook') != 'prerouting' or chain.get('type') != 'nat' or key[:2] == ('inet', TABLE):
            continue
        rows = entries.get(key, [])
        dest = (family, table, 'DOCKER')
        target = chains.get(dest)
        expr = rows[0].get('expr', []) if len(rows) == 1 else []
        if chain.get('policy', 'accept') != 'accept':
            reason = 'non-accept base-chain policy'
        elif not rows:
            reason = None
        elif (family not in ('ip', 'ip6') or table != 'nat' or name != 'PREROUTING'
              or chain.get('prio') not in (-100, 'dstnat')):
            reason = 'not a standard Docker NAT hook'
        elif len(rows) != 1:
            reason = 'multiple prerouting rules'
        elif target is None:
            reason = 'Docker target chain missing'
        elif any(target.get(k) is not None for k in ('hook', 'type', 'policy', 'prio', 'dev')):
            reason = 'Docker target is not a regular chain'
        elif entries.get(dest):
            reason = 'Docker target contains rules'
        elif not isinstance(expr, list) or not 1 <= len(expr) <= 16:
            reason = 'unrecognized rule expression list'
        elif expr[-1] != {'jump': {'target': 'DOCKER'}}:
            reason = 'rule does not end in a jump to Docker'
        else:
            reason = None
            for statement in expr[:-1]:
                if not isinstance(statement, dict) or len(statement) != 1:
                    reason = 'unrecognized rule statement'; break
                if 'match' in statement:
                    
                    
                    
                    match = statement['match']
                    if not isinstance(match, dict) or not {'left','right','op'} <= set(match):
                        reason = 'unrecognized match statement'; break
                elif 'xt' in statement:
                    
                    
                    
                    xt = statement['xt']
                    if (xt is None and opaque_proof is not None and len(expr) == 3 and expr[0] == {'xt': None}
                            and isinstance(expr[1], dict) and set(expr[1]) == {'counter'}):
                        if opaque_proof(key, rows[0], target):
                            continue
                    if not (isinstance(xt, dict) and set(xt) <= {'type','name','rev','revision'}
                            and xt.get('type') == 'match' and xt.get('name') == 'addrtype'
                            and all(type(xt[k]) is int and 0 <= xt[k] <= 255 for k in ('rev','revision') if k in xt)):
                        reason = 'unsupported xtables expression: ' + str(xt)[:120]; break
                elif 'counter' in statement:
                    counter = statement['counter']
                    if counter is not None and not (isinstance(counter, dict) and set(counter) <= {'packets','bytes'}):
                        reason = 'unrecognized counter statement'; break
                else:
                    reason = 'unsupported statement: ' + next(iter(statement)); break
        report.append({'chain': list(key), 'compatible': reason is None,
                       'reason': reason or ('empty hook' if not rows else 'verified text addrtype and empty Docker jump' if {'xt': None} in expr else 'predicate/counter and empty Docker jump'),
                       'rule_count': len(rows), 'docker_target_rule_count': len(entries.get(dest, [])) if target else None})
    return report


def nat_prerouting_conflicts(rules):
    return [tuple(item['chain']) for item in nat_prerouting_report(rules) if not item['compatible']]


def opaque_docker_text_proof(key, row, target):
    """Older nft JSON loses xt match metadata. Verify the complete textual
    hook and empty target from the same table, including kernel rule handles.
    No arbitrary xt:null or unknown target is ever accepted on JSON alone.
    """
    family, table, name = key
    if (family not in ('ip', 'ip6') or table != 'nat' or name != 'PREROUTING'
            or type(row.get('handle')) is not int or type(target.get('handle')) is not int):
        return False
    try:
        text = run(['nft','-a','list','table',family,table]).stdout
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return False
    
    
    def chain_lines(chain):
        pattern = r'^[^\S\n]*chain '+chain+r' \{[^\S\n]*(?:# handle (\d+))?[^\S\n]*\n([^{}]*?)^[^\S\n]*\}[^\S\n]*$'
        matches = re.findall(pattern,text,re.M)
        if len(matches) != 1:
            return None
        handle, body = matches[0]
        return handle, [line.strip() for line in body.splitlines() if line.strip()]
    source = chain_lines('PREROUTING')
    dest = chain_lines('DOCKER')
    if not source or not dest or dest != (str(target['handle']), []) or len(source[1]) != 2:
        return False
    header, rule = source[1]
    if not re.fullmatch(r'type nat hook prerouting priority (?:dstnat|-100); policy accept;',header):
        return False
    return bool(re.fullmatch(r'fib daddr type local counter packets \d+ bytes \d+ jump DOCKER\s+# handle '+str(row['handle']),rule))


def firewall_report():
    rules = json.loads(run(['nft','-j','-a','list','ruleset']).stdout)['nftables']
    report = nat_prerouting_report(rules, opaque_docker_text_proof)
    legacy = []
    for binary in ('iptables-legacy-save','ip6tables-legacy-save'):
        if shutil.which(binary):
            p = run([binary,'-t','nat'], check=False)
            if p.returncode or any(line.startswith('-A PREROUTING ') for line in p.stdout.splitlines()):
                legacy.append(binary)
    return {'compatible': all(item['compatible'] for item in report) and not legacy,
            'nat_hooks': report, 'legacy_conflicts': legacy}


def check_nat_compatibility():
    report = firewall_report()
    conflicts = [item for item in report['nat_hooks'] if not item['compatible']]
    if conflicts:
        names = '; '.join(' '.join(str(v) for v in item['chain']) + ' (' + item['reason'] + ')' for item in conflicts)
        raise RuntimeError('Existing NAT prerouting rules require review: '+names[:360]+'. AdGuard enforcement was not enabled.')
    if report['legacy_conflicts']:
        raise RuntimeError('Legacy NAT compatibility cannot be confirmed: '+', '.join(report['legacy_conflicts']))

def compatibility():
    for tool in ('nft','ip','ss','systemctl','htpasswd'):
        if not shutil.which(tool):
            raise RuntimeError('Missing required command: '+tool)
    from content_protection_adguard import check_binary
    check_binary(sys.modules[__name__])
    if run(['systemctl','is-active','--quiet',TIMER], check=False).returncode:
        raise RuntimeError('Install and start the independent rollback watchdog first')
    check_nat_compatibility()
    return inventory()


def query(host, name, tcp=False):
    ident = secrets.randbelow(65536)
    payload = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(x)])+x.encode('ascii') for x in name.split('.')) + b'\0'+struct.pack('!HH',1,1)
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((host, PORT))
        if tcp:
            sock.sendall(struct.pack('!H',len(payload))+payload)
            with sock.makefile('rb') as f:
                length = struct.unpack('!H',f.read(2))[0]
                reply = f.read(length)
        else:
            sock.send(payload)
            reply = sock.recv(4096)
    rid,flags,qd,an,_,_ = struct.unpack('!6H',reply[:12])
    if rid != ident or not flags & 0x8000 or flags & 0x0200 or qd != 1:
        raise RuntimeError('Invalid DNS response')
    return flags & 15, an, reply


def _zero_answer(raw):
    
    def skip_name(pos):
        while pos < len(raw):
            size=raw[pos]
            if size==0: return pos+1
            if size&0xc0==0xc0: return pos+2
            if size>63: raise ValueError('Invalid DNS label')
            pos+=size+1
        raise ValueError('Truncated DNS name')
    qd,an=struct.unpack_from('!HH',raw,4)
    pos=12
    for _ in range(qd): pos=skip_name(pos)+4
    values=[]
    for _ in range(an):
        pos=skip_name(pos)
        typ,cls,ttl,length=struct.unpack_from('!HHIH',raw,pos);pos+=10
        if pos+length>len(raw):raise ValueError('Truncated DNS answer')
        if typ==1 and cls==1 and length==4:values.append(raw[pos:pos+4])
        pos+=length
    return bool(values) and all(v==b'\0'*4 for v in values)


def health(policy, *, full=False):
    if run(['systemctl','is-active','--quiet',SERVICE],check=False).returncode:
        raise RuntimeError('Resolver service is not active')
    hosts = ['127.0.0.1']
    if any('inet6' in x['families'] for x in policy['devices']):
        hosts.append('::1')
    for host in hosts:
        for tcp in ([False,True] if full else [False]):
            rc,n,raw=query(host,PROBE,tcp)
            if rc or n < 1 or not _zero_answer(raw):
                raise RuntimeError('Local blocking probe failed')
            rc,n,raw=query(host,'example.com',tcp)
            if rc or not n or _zero_answer(raw):
                raise RuntimeError('Upstream DNS probe failed')
    if full and policy['preset'] in ('security','family'):
        for name in ['malware.testcategory.com'] + (['nudity.testcategory.com'] if policy['preset']=='family' else []):
            rc,n,raw=query('127.0.0.1',name)
            if not (rc==3 or (rc==0 and n>0 and _zero_answer(raw))):
                raise RuntimeError('Provider category probe failed: '+name)


