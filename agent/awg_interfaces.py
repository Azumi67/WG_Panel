import argparse
import fcntl
import ipaddress
import json
import os
import re
import stat
import secrets
import shutil
import subprocess
import sys
import time
import tempfile
from contextlib import nullcontext
from pathlib import Path

from agent import protocols

SYSTEMD = Path('/etc/systemd/system')
PREFIX = 'wgpanel-awg-'


def directory():
    protocols.init_root()
    root = protocols.ROOT / 'interfaces'
    root.mkdir(mode=0o700, exist_ok=True)
    if not protocols.safe_directory(root) or root.stat().st_mode & 0o077:
        raise RuntimeError('Unsafe AWG interface state directory.')
    return root


def name_of(value):
    if not isinstance(value, str) or not re.fullmatch(r'awg[a-z0-9_-]{1,11}', value):
        raise ValueError('Use awg followed by 1–11 lowercase letters, digits, underscores or hyphens.')
    return value


def validate(data):
    name = name_of(data.get('name'))
    if not isinstance(data.get('address'), str) or len(data['address']) > 32 or '/' not in data['address']:
        raise ValueError('Enter an IPv4 address with CIDR prefix.')
    try:
        address = ipaddress.IPv4Interface(data['address'])
    except ValueError:
        raise ValueError('Enter a valid IPv4 address with CIDR prefix.') from None
    private = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    if not 16 <= address.network.prefixlen <= 30 or not any(address.network.subnet_of(net) for net in private) or address.ip in (address.network.network_address,address.network.broadcast_address):
        raise ValueError('Use a private IPv4 host address with a /16–/30 prefix.')
    port = data.get('port')
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('Choose a UDP port from 1024 to 65535.')
    return {'name':name,'address':str(address),'port':port}


def command(*args, timeout=10, input=None):
    result = subprocess.run(list(args), input=input, text=True, capture_output=True, timeout=timeout, env={'PATH':protocols.BUILD_PATH,'LANG':'C','HOME':'/nonexistent'})
    if result.returncode:
        raise RuntimeError('Server command failed: '+Path(args[0]).name+'. Check the interface journal.')
    return result.stdout.strip()


def read_record(name):
    name = name_of(name)
    root = directory()
    if (root/'.recovery-in-progress').exists() or (root/'.recovery-in-progress').is_symlink():
        raise RuntimeError('Interrupted AWG reconstruction requires administrator review.')
    path = root/name
    if not protocols.safe_directory(path) or path.stat().st_mode & 0o077:
        raise RuntimeError('Interface record unavailable or unsafe.')
    for file in ('config.json','private.key'):
        info = (path/file).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError('Unsafe interface record.')
    data = json.loads((path/'config.json').read_text())
    record = validate(data)
    if record['name'] != name or data.get('generation') not in protocols.RELEASES:
        raise RuntimeError('Invalid interface record.')
    record['generation'] = data['generation']
    if data.get('managed') is True:
        record['managed'] = True
        record['headers'] = data.get('headers')
        record['egress'] = data.get('egress')
        if not isinstance(record['egress'],str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',record['egress']):
            raise RuntimeError('Invalid AWG outbound interface.')
        for filename in ('panel.conf','runtime.conf'):
            info = (path/filename).lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise RuntimeError('Unsafe AWG configuration.')
        if 'settings' in data:
            record['settings'] = validate_settings(record, data['settings'])
        parameters(record)
    return record


def parameters(record):
    headers = record.get('headers')
    if not isinstance(headers, list) or len(headers) != 4 or any(type(x) is not int or not 5 <= x <= 2147483000 for x in headers) or len(set(headers)) != 4:
        raise RuntimeError('Invalid AWG header configuration.')
    defaults = dict(Jc=4, Jmin=40, Jmax=100, S1=32, S2=48, S3=16, S4=16, **{f'H{i+1}':f'{v}-{v+1023}' for i,v in enumerate(headers)})
    defaults.update(record.get('settings', {}))
    return defaults



OPTIONAL_31 = {'ContentPaddingAddition': (0, 128), 'RekeyAfterTime': (60, 180), 'RekeyTimeout': (1, 10), 'RejectAfterTime': (180, 600), 'KeepaliveTimeout': (5, 60), 'MaxHandshakeAttempts': (1, 20)}


def validate_settings(record, values):
    if not isinstance(values, dict):
        raise ValueError('Invalid interface settings.')
    core = {'Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4'}
    optional = OPTIONAL_31 if record['generation'] == '3.1' else {}
    if not core <= values.keys() or values.keys() - core - optional.keys():
        raise ValueError('Provide all core parameters and only supported generation-specific fields.')
    out = {}
    for key, low, high in [('Jc',1,128),('Jmin',1,1280),('Jmax',1,1280),*[(f'S{i}',0,128) for i in range(1,5)]]:
        raw = str(values[key])
        if not re.fullmatch(r'[0-9]{1,4}', raw) or not low <= int(raw) <= high:
            raise ValueError(f'{key} must be between {low} and {high}.')
        out[key] = int(raw)
    if out['Jmin'] >= out['Jmax'] or out['S1']+56 == out['S2']:
        raise ValueError('Invalid size relationship.')
    ranges = []
    for i in range(1,5):
        key = f'H{i}'
        raw = str(values[key])
        if not re.fullmatch(r'[0-9]{1,10}(?:-[0-9]{1,10})?',raw):
            raise ValueError(f'Invalid {key} range.')
        a, _, b = raw.partition('-'); lo, hi = int(a), int(b or a)
        if not 1 <= lo <= hi <= 4294967295 or any(lo <= end and start <= hi for start,end in ranges):
            raise ValueError('Header ranges must be non-overlapping unsigned integers.')
        ranges.append((lo,hi)); out[key] = str(lo) if lo == hi else f'{lo}-{hi}'
    for key,(low,high) in optional.items():
        raw = str(values.get(key,''))
        if not raw:
            continue
        if not re.fullmatch(r'[0-9]{1,4}(?:-[0-9]{1,4})?',raw):
            raise ValueError(f'Invalid {key} range.')
        a,_,b = raw.partition('-'); lo,hi = int(a),int(b or a)
        if not low <= lo <= hi <= high:
            raise ValueError(f'{key} must be within {low}–{high}.')
        out[key] = str(lo) if lo == hi else f'{lo}-{hi}'
    if 'RejectAfterTime' in out and 'RekeyAfterTime' in out and int(out['RejectAfterTime'].split('-')[0]) <= int(out['RekeyAfterTime'].split('-')[-1]):
        raise ValueError('RejectAfterTime must exceed RekeyAfterTime.')
    return out


def edit_settings(record, values):
    if not record.get('managed') or active(record['name']) != 'inactive':
        raise RuntimeError('Stop the managed interface before editing parameters.')
    updated = dict(record, settings=validate_settings(record,values))
    if parameters(updated) == parameters(record):
        return
    path = directory()/record['name']
    files = ('config.json','panel.conf','runtime.conf')
    originals = {name:(path/name).read_text() for name in files}
    if any(re.search(r'(?im)^\s*\[Peer\]', originals[name]) for name in files[1:]):
        raise RuntimeError('Remove all peers before changing interface protocol parameters.')
    runtime,panel = managed_configs(updated,(path/'private.key').read_text())
    try:
        for name,content in zip(files,(json.dumps(updated)+'\n',panel,runtime)):
            atomic_replace(path/name,content,0o600)
    except Exception:
        for name,content in originals.items():
            atomic_replace(path/name,content,0o600)
        raise

def firewall_rules(record):
    name = name_of(record['name'])
    network = str(ipaddress.IPv4Interface(record['address']).network)
    egress = record['egress']
    if not isinstance(egress, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', egress) or egress == name:
        raise RuntimeError('Invalid AWG outbound interface.')
    return [
        ('-w','5','FORWARD','-i',name,'-o',egress,'-s',network,'-j','ACCEPT'),
        ('-w','5','FORWARD','-i',egress,'-o',name,'-d',network,'-m','conntrack','--ctstate','RELATED,ESTABLISHED','-j','ACCEPT'),
        ('-w','5','-t','nat','POSTROUTING','-s',network,'-o',egress,'-j','MASQUERADE'),
    ]


def firewall_command(rule, action):
    pos = 4 if '-t' in rule else 2
    return ['iptables', *rule[:pos], action, *rule[pos:]]


def firewall_hooks(record):
    rules = firewall_rules(record)
    lines = ['PostUp = sysctl -w net.ipv4.ip_forward=1']
    for key, action in (('PostUp','-I'), ('PostDown','-D')):
        for rule in rules:
            args = firewall_command(rule, action)
            args = ['%i' if i > 0 and args[i-1] in ('-i','-o') and arg == record['name'] else arg for i,arg in enumerate(args)]
            lines.append(key+' = '+' '.join(args))
    return '\n'.join(lines)+'\n'


def sync_firewall_hooks(record):
    path = directory()/record['name']/'panel.conf'
    original = path.read_text()
    match = re.search(r'(?m)^\s*\[Interface\][ \t]*\n', original)
    if not match:
        raise RuntimeError('Invalid panel AWG configuration.')
    body = original[match.end():]
    next_section = re.search(r'(?m)^\s*\[[^\]\n]+\]', body)
    end = next_section.start() if next_section else len(body)
    header = re.sub(r'(?im)^[ \t]*Post(?:Up|Down)[ \t]*=.*(?:\n|$)', '', body[:end])
    updated = original[:match.end()] + firewall_hooks(record) + header + body[end:]
    if updated != original:
        atomic_replace(path, updated, 0o600)


def forwarding(record, enable):
    if enable:
        command('sysctl','-w','net.ipv4.ip_forward=1')
    for rule in firewall_rules(record):
        args = lambda action: firewall_command(rule, action)
        result = subprocess.run(args('-C'),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,env={'PATH':protocols.BUILD_PATH,'LANG':'C','HOME':'/nonexistent'})
        if result.returncode not in (0,1):
            raise RuntimeError('Could not check AWG firewall rule.')
        if enable and result.returncode == 1:
            command(*args('-I'))
        elif not enable and result.returncode == 0:
            command(*args('-D'))


def unit(name):
    return PREFIX+name_of(name)+'.service'


def service_owned(record):
    name = record['name']
    path = SYSTEMD/unit(name)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or path.read_text() != unit_contents(record):
        raise RuntimeError('The managed interface unit is missing or has changed. Review it over SSH.')
    fields = dict(line.split('=',1) for line in command('systemctl','show',unit(name),'--property=FragmentPath,DropInPaths').splitlines() if '=' in line)
    if fields.get('FragmentPath') != str(path) or fields.get('DropInPaths'):
        raise RuntimeError('The interface unit is overridden. Review it over SSH.')


def active(name):
    result = subprocess.run(['systemctl','show',unit(name),'--property=ActiveState','--value'],capture_output=True,text=True,timeout=8)
    state = result.stdout.strip()
    if result.returncode or state not in ('active','inactive','failed','activating','deactivating','reloading'):
        return 'unknown'
    return state


def records():
    root = directory()
    if (root/'.recovery-in-progress').exists() or (root/'.recovery-in-progress').is_symlink():
        raise RuntimeError('Interrupted AWG reconstruction requires administrator review.')
    return [read_record(p.name) for p in sorted(root.iterdir()) if re.fullmatch(r'awg[a-z0-9_-]{1,11}',p.name)]


def boot_state(name):
    try:
        result = subprocess.run(['systemctl','is-enabled',unit(name)],capture_output=True,text=True,timeout=5)
        state = result.stdout.strip()
        return state if state in ('enabled','disabled','masked','static','enabled-runtime') else 'unknown'
    except (OSError,subprocess.SubprocessError):
        return 'unknown'


def edit_egress(record, value):
    if not record.get('managed') or active(record['name']) != 'inactive':
        raise RuntimeError('Stop the managed interface before editing outbound routing.')
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',value) or value == record['name']:
        raise ValueError('Choose a valid outbound network interface.')
    if value == record['egress']:
        return
    links = json.loads(command('ip','-j','link','show','dev',value))
    if not any(row.get('ifname') == value and row.get('link_type') != 'loopback' for row in links):
        raise ValueError('The selected outbound interface does not exist or is loopback.')
    path = directory()/record['name']
    original = (path/'config.json').read_text()
    panel = (path/'panel.conf').read_text()
    updated = dict(record,egress=value)
    firewall_rules(updated)
    try:
        atomic_replace(path/'config.json',json.dumps(updated)+'\n',0o600)
        sync_firewall_hooks(updated)
    except Exception:
        atomic_replace(path/'config.json',original,0o600)
        atomic_replace(path/'panel.conf',panel,0o600)
        raise


def link_counters(name):
    rows = json.loads(command('ip','-j','-s','link','show','dev',name))
    if not isinstance(rows,list) or len(rows) != 1:
        raise ValueError('Interface counters unavailable.')
    row = rows[0]
    counters = row.get('stats64') or row.get('stats') or {}
    values = {}
    for direction in ('rx','tx'):
        raw = counters.get(direction, {}).get('bytes')
        if type(raw) is not int or raw < 0:
            raise ValueError('Interface counters unavailable.')
        values[direction] = raw
    return values


def link_traffic_sample(name):
    before = link_counters(name)
    start = time.monotonic()
    time.sleep(1)
    after = link_counters(name)
    elapsed = time.monotonic() - start
    if elapsed <= 0 or any(after[k] < before[k] for k in before):
        raise ValueError('Interface counters reset during sampling.')
    return {'received_bytes': after['rx'], 'sent_bytes': after['tx'],
            'received_bytes_per_second': round((after['rx']-before['rx'])/elapsed),
            'sent_bytes_per_second': round((after['tx']-before['tx'])/elapsed)}


def diagnostics(record):
    name = record['name']
    state = active(name)
    report = {'service':state,'boot':boot_state(name),'generation':record['generation']}
    def probe(key, fn):
        try:
            report[key] = fn()
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            report[key] = 'Unavailable'
    probe('ipv4_forwarding',lambda: command('sysctl','-n','net.ipv4.ip_forward') == '1')
    if record.get('managed'):
        report['outbound_interface'] = record['egress']
        def firewall_present():
            return sum(subprocess.run(firewall_command(rule,'-C'),capture_output=True,timeout=5).returncode == 0 for rule in firewall_rules(record))
        probe('firewall_rules_present',firewall_present)
        probe('default_route_devices',lambda: ', '.join(sorted({str(row['dev']) for row in json.loads(command('ip','-j','-4','route','show','default')) if row.get('dev')})) or 'None')
    if state == 'active':
        awg = str(protocols.ROOT/record['generation']/'bin'/'awg')
        probe('address_present',lambda: any(a.get('local') == str(ipaddress.ip_interface(record['address']).ip) and a.get('prefixlen') == ipaddress.ip_interface(record['address']).network.prefixlen for row in json.loads(command('ip','-j','-4','addr','show','dev',name)) for a in row.get('addr_info',[])))
        probe('port_matches',lambda: command(awg,'show',name,'listen-port') == str(record['port']))
        def handshakes():
            values = [int(line.split()[1]) for line in command(awg,'show',name,'latest-handshakes').splitlines() if len(line.split()) == 2]
            return sum(0 < time.time()-v < 180 for v in values if v > 0)
        probe('recent_handshakes',handshakes)
        def transfer():
            values = [line.split() for line in command(awg,'show',name,'transfer').splitlines()]
            return {'received_bytes':sum(int(v[1]) for v in values if len(v)==3),'sent_bytes':sum(int(v[2]) for v in values if len(v)==3)}
        probe('transfer',transfer)
        probe('tunnel_traffic',lambda: link_traffic_sample(name))
    return report


def service_journal(name):
    record = read_record(name_of(name))
    service_owned(record)
    output = command('journalctl', '--unit='+unit(record['name']), '--lines=100', '--no-pager', '--output=short-iso', timeout=8)
    output = re.sub(r'(?i)(\b(?:private[_ -]?key|preshared[_ -]?key)\s*[=:]\s*)[^\s,;]+', r'\1[redacted]', output)
    return {'name':record['name'], 'journal':output[-32000:]}


def status():
    selected = protocols.selection()
    runtime_status = protocols.web_status()
    verified = bool(selected and runtime_status.get('verified', protocols.successful_test(runtime_status.get('job') or {},selected)))
    return {'generation':selected,'verified':verified,'interfaces':[dict(r,state=active(r['name']),boot=boot_state(r['name']), **({'parameters':parameters(r)} if r.get('managed') else {})) for r in records()]}


def conflict(record):
    name = record['name']
    net = ipaddress.ip_interface(record['address']).network
    for row in records():
        if row['name'] != name and (row['port']==record['port'] or net.overlaps(ipaddress.ip_interface(row['address']).network)):
            raise RuntimeError('The network or port overlaps another managed AWG interface.')
    if Path('/sys/class/net',name).exists() or Path('/etc/wireguard',name+'.conf').exists() or Path('/run/amneziawg',name+'.sock').exists():
        raise RuntimeError('An interface, WireGuard configuration or AWG socket already uses this name.')
    for row in json.loads(command('ip','-j','-4','route','show','table','all')):
        dst = row.get('dst')
        if dst and dst != 'default':
            if record.get('managed') and row.get('type') == 'blackhole':
                try:
                    if ipaddress.ip_network(dst, strict=False).subnet_of(net):
                        continue
                except (ValueError, TypeError):
                    pass
            try:
                if net.overlaps(ipaddress.ip_network(dst,strict=False)):
                    raise RuntimeError('The requested network overlaps an existing host route.')
            except ValueError:
                continue
    for line in command('ss','-H','-lun').splitlines():
        fields = line.split()
        if len(fields)>3 and fields[3].rsplit(':',1)[-1]==str(record['port']):
            raise RuntimeError('The UDP port is already in use.')
    for file in Path('/etc/wireguard').glob('*.conf'):
        if not file.is_file() or file.stat().st_size > 16*1024*1024:
            raise RuntimeError('Cannot safely inspect a WireGuard configuration.')
        text = file.read_text(errors='replace')
        if re.search(r'^\s*ListenPort\s*=\s*'+str(record['port'])+r'\s*(?:#.*)?$',text,re.M):
            raise RuntimeError('The UDP port is reserved by a WireGuard configuration.')
        for match in re.finditer(r'^\s*Address\s*=\s*([^#\n]+)',text,re.M):
            for value in match[1].split(','):
                try:
                    other = ipaddress.ip_interface(value.strip()).network
                except ValueError:
                    continue
                if other.version == 4 and net.overlaps(other):
                    raise RuntimeError('The network is reserved by a WireGuard configuration.')


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path, text, mode):
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        with os.fdopen(fd,'w') as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        sync_directory(path.parent)
    except Exception:
        path.unlink(missing_ok=True)
        raise


def unit_contents(record):
    name = record['name']
    root = protocols.PANEL_ROOT
    python = Path(sys.executable).resolve()
    binary = protocols.ROOT/record['generation']/'bin'/'amneziawg-go'
    for path in (root,python,binary):
        if not re.fullmatch(r'/[A-Za-z0-9_./-]+',str(path)):
            raise RuntimeError('Unsupported systemd installation path.')
    base = f'{python} -m agent.awg_interfaces'
    cleanup = f'ExecStopPost={base} cleanup {name}\nTimeoutStartSec=45\nTimeoutStopSec=20' if record.get('managed') else 'TimeoutStartSec=25\nTimeoutStopSec=10'
    return f'[Unit]\nDescription=WG Panel AWG interface {name}\nAfter=network.target\n\n[Service]\nType=exec\nWorkingDirectory={root}\nExecStartPre={base} check {name}\nExecStart={binary} -f {name}\nExecStartPost={base} configure {name}\n{cleanup}\nRestart=no\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n'


def service_absent(name):
    result = subprocess.run(['systemctl','show',unit(name),'--property=LoadState','--value'],capture_output=True,text=True,timeout=8)
    return result.stdout.strip() == 'not-found'


def managed_record(record):
    record = dict(record)
    record['managed'] = True
    record['headers'] = [secrets.randbelow(400000000)+1000000+i*500000000 for i in range(4)]
    routes = json.loads(command('ip','-j','-4','route','show','default'))
    record['egress'] = next((row.get('dev') for row in routes if row.get('dev')), None)
    if not isinstance(record['egress'], str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',record['egress']) or record['egress'] == record['name']:
        raise RuntimeError('No valid default IPv4 outbound interface was found.')
    return record


def managed_configs(record, key):
    config = "[Interface]\nPrivateKey = "+key.strip()+"\nListenPort = "+str(record["port"])+"\n" + "".join(f"{k} = {v}\n" for k,v in parameters(record).items())
    return config, config+"Address = "+record["address"]+"\nMTU = 1280\n"+firewall_hooks(record)


def atomic_replace(path, content, mode):
    fd, tmp = tempfile.mkstemp(prefix=".awg-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            os.fchmod(out.fileno(), mode)
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        sync_directory(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def adopt(record):
    if record.get("managed"):
        return
    name = record["name"]
    if active(name) != "inactive" or Path("/sys/class/net", name).exists() or Path("/run/amneziawg", name+".sock").exists():
        raise RuntimeError("Stop the legacy interface before enabling panel management.")
    if protocols.selection() != record["generation"]:
        raise RuntimeError("The installed AWG generation does not match this interface.")
    service_owned(record)
    updated = managed_record(record)
    conflict(updated)
    path = directory()/name
    service = SYSTEMD/unit(name)
    config_path = path/"config.json"
    old_record = config_path.read_text()
    old_service = service.read_text()
    runtime, panel = managed_configs(updated, (path/"private.key").read_text())
    created = []
    try:
        for filename, content in (("runtime.conf", runtime), ("panel.conf", panel)):
            dest = path/filename
            put(dest, content, 0o600)
            created.append(dest)
        atomic_replace(service, unit_contents(updated), 0o644)
        atomic_replace(config_path, json.dumps(updated)+"\n", 0o600)
        command("systemctl", "daemon-reload")
    except Exception:
        atomic_replace(config_path, old_record, 0o600)
        atomic_replace(service, old_service, 0o644)
        for dest in created:
            dest.unlink(missing_ok=True)
        command("systemctl", "daemon-reload")
        raise


def create(data):
    record = validate(data)
    if (protocols.ROOT/'.runtime-swap').exists():
        raise RuntimeError('An interrupted runtime transaction requires administrator review.')
    state = status()
    if not state['verified']:
        raise RuntimeError('Run a successful isolated test on this server first.')
    record['generation'] = state['generation']
    if data.get('managed') is True:
        record = managed_record(record)
    name = record['name']
    path = directory()/name
    service = SYSTEMD/unit(name)
    if path.exists() or path.is_symlink() or service.exists() or service.is_symlink() or not service_absent(name):
        raise RuntimeError('An interface record or service already exists.')
    conflict(record)
    contents = unit_contents(record)
    key = command(str(protocols.ROOT/record['generation']/'bin'/'awg'),'genkey')
    if not re.fullmatch(r'[A-Za-z0-9+/]{43}=',key):
        raise RuntimeError('Invalid runtime key output.')
    path.mkdir(mode=0o700)
    written = False
    try:
        put(path/'private.key',key+'\n',0o600)
        put(path/'config.json',json.dumps(record)+'\n',0o600)
        if record.get('managed'):
            runtime, panel = managed_configs(record, key)
            put(path/'runtime.conf',runtime,0o600)
            put(path/'panel.conf',panel,0o600)
        put(service,contents,0o644)
        written = True
        command('systemctl','daemon-reload')
    except Exception:
        if written:
            service.unlink(missing_ok=True)
        for filename in ('private.key','config.json','runtime.conf','panel.conf'):
            (path/filename).unlink(missing_ok=True)
        path.rmdir()
        raise


def configure(name):
    record = read_record(name)
    # An emergency grant is tied to the previous runtime invocation, even
    # across boot or agent environment changes. Review before restarting.
    from agent.awg_outage_guard import read as read_outage_grant
    grant = read_outage_grant(record) if record.get('managed') else None
    if grant:
        raise RuntimeError('Clear the previous AWG outage grant after local accounting review before starting a new invocation.')
    if (directory()/('.customer-operation-'+name)).exists():
        raise RuntimeError('Interrupted AWG peer operation; offline review required.')
    if protocols.selection()!=record['generation']:
        raise RuntimeError('The installed runtime no longer matches this interface.')
    sock = Path('/run/amneziawg',name+'.sock')
    deadline = time.monotonic()+10
    while not sock.is_socket():
        if time.monotonic()>=deadline:
            raise RuntimeError('AWG control socket did not become ready.')
        time.sleep(.1)
    awg = str(protocols.ROOT/record['generation']/'bin'/'awg')
    if record.get('managed'):
        command(awg,'setconf',name,str(directory()/name/'runtime.conf'))
        command('ip','link','set','dev',name,'mtu','1280')
    else:
        command(awg,'set',name,'private-key',str(directory()/name/'private.key'),'listen-port',str(record['port']))
    key = (directory()/name/'private.key').read_text()
    if command(awg,'show',name,'public-key') != command(awg,'pubkey',input=key) or command(awg,'show',name,'listen-port') != str(record['port']):
        raise RuntimeError('AWG port verification failed.')
    command('ip','address','add',record['address'],'dev',name)
    command('ip','link','set','dev',name,'up')
    if record.get('managed'):
        forwarding(record, True)
        sync_firewall_hooks(record)


def delete_interface(record, finalize=None):
    name = record['name']
    service_owned(record)
    state, boot = active(name), boot_state(name)
    if state not in ('active', 'inactive', 'failed') or boot not in ('enabled', 'enabled-runtime', 'disabled'):
        raise RuntimeError('Interface service is busy or its boot state cannot be verified.')
    root = directory()
    path = root/name
    service = SYSTEMD/unit(name)
    expected = {'config.json','private.key'} | ({'panel.conf','runtime.conf'} if record.get('managed') else set())
    if {f.name for f in path.iterdir()} != expected:
        raise RuntimeError('Unexpected interface files; review over SSH before deletion.')
    contents = service.read_text()
    stage = Path(tempfile.mkdtemp(prefix='.delete-'+name+'-', dir=root))
    moved = removed = False
    try:
        if state == 'active' or Path('/sys/class/net',name).exists():
            command('systemctl','stop',unit(name),timeout=50)
        if active(name) not in ('inactive','failed') or Path('/sys/class/net',name).exists():
            raise RuntimeError('Interface did not stop. No customer records were removed.')
        command('systemctl','disable',unit(name),timeout=20)
        if record.get('managed'):
            forwarding(record, False)
        put(stage/'service.txt',contents,0o600)
        put(stage/'state.json',json.dumps({'name':name,'boot':boot,'state':state})+'\n',0o600)
        os.replace(path,stage/name); moved=True
        service.unlink(); removed=True
        command('systemctl','daemon-reload')
        if finalize is not None:
            finalize()
    except BaseException:
        try:
            if moved:
                os.replace(stage/name,path)
            if removed:
                put(service,contents,0o644)
                command('systemctl','daemon-reload')
            if boot in ('enabled','enabled-runtime'):
                args=['systemctl','enable']+(['--runtime'] if boot=='enabled-runtime' else [])+[unit(name)]
                command(*args,timeout=20)
            # Leave a previously running interface stopped after a failed deletion.
            shutil.rmtree(stage)
        except Exception:
            raise RuntimeError('Deletion recovery requires administrator review. Protected files remain in '+str(stage)+'.') from None
        raise
    # Database is committed at this point. Do not attempt to undo it if cleanup fails.
    try:
        shutil.rmtree(stage)
    except OSError:
        return 'Deletion completed; remove the protected staging directory over SSH: '+str(stage)
    return ''


def mutate(data, *, node=False, finalize=None):
    from scripts import deployment
    from agent.protocols import web_preflight
    web_preflight(node=node)
    configured = Path(os.environ.get('WIREGUARD_CONF_PATH','/etc/wireguard')).resolve()
    if configured != Path('/etc/wireguard'):
        raise RuntimeError('This interface preview requires the standard WireGuard configuration directory.')
    if node:
        from agent.node_agent import _node_ops_locked
        guard = _node_ops_locked()
    else:
        guard = nullcontext()
    with deployment.deployment_lock(protocols.PANEL_ROOT),guard:
        if not node:
            from scripts import startup_upgrade as startup, postgres_restore
            if startup.active_maintenance() or startup.manual_migration_running() or postgres_restore.active() or postgres_restore.blocked():
                raise RuntimeError('Another maintenance operation is active or needs review.')
        fd = os.open(directory()/'.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if protocols.job_active():
                raise RuntimeError('Wait for runtime maintenance to finish.')
            if any(directory().glob('.delete-*')):
                raise RuntimeError('An interrupted AWG deletion requires administrator review before further operations.')
            action = data.get('action')
            if any(directory().glob('.customer-operation-*')) and action not in ('stop','diagnostics'):
                raise RuntimeError('An interrupted AWG peer transaction requires offline review.')
            if action == 'create':
                if node and data.get('managed') is True:
                    from agent.awg_customers import enabled
                    if not enabled():
                        raise RuntimeError('Remote AWG lifecycle pilot is disabled.')
                create(data)
            elif action == 'adopt':
                if node:
                    from agent.awg_customers import enabled
                    if not enabled():
                        raise RuntimeError('Remote AWG lifecycle pilot is disabled.')
                adopt(read_record(data.get('name')))
            elif action in ('peer_list','peer_add','peer_remove'):
                from agent.awg_test_peers import operate
                record = read_record(data.get('name'))
                if record.get('managed'):
                    raise RuntimeError('Use the main Peers page for managed interfaces.')
                service_owned(record)
                return dict(status(),test_peers=operate(record,data))
            elif action in ('boot_enable','boot_disable','edit_egress','edit_settings','diagnostics'):
                if node and action != 'diagnostics':
                    raise RuntimeError('This operation is available for local interfaces only.')
                record = read_record(data.get('name'))
                service_owned(record)
                if action == 'diagnostics':
                    return dict(status(),diagnostics=diagnostics(record))
                if not record.get('managed'):
                    raise RuntimeError('Enable panel management first.')
                if action == 'edit_egress':
                    edit_egress(record,data.get('egress'))
                elif action == 'edit_settings':
                    edit_settings(record,data.get('settings'))
                else:
                    if action == 'boot_enable' and protocols.selection() != record['generation']:
                        raise RuntimeError('Install the original AWG generation before enabling boot activation.')
                    command('systemctl','enable' if action == 'boot_enable' else 'disable',unit(record['name']),timeout=20)
            elif action in ('start','stop','restart','delete'):
                record = read_record(data.get('name'))
                name = record['name']
                service_owned(record)
                if action in ('start','restart') and protocols.selection() != record['generation']:
                    raise RuntimeError('Install the original AWG generation before starting this interface.')
                state = active(name)
                if state not in ('active','inactive','failed'):
                    raise RuntimeError('Interface state is unavailable or busy.')
                if action in ('stop','restart') and state == 'active' and not record.get('managed'):
                    awg = str(protocols.ROOT/record['generation']/'bin'/'awg')
                    if command(awg,'show',name,'peers'):
                        raise RuntimeError('This test interface has peers attached. Remove the test peers before stopping or restarting it.')
                if action == 'delete':
                    if node and record.get('managed'):
                        from agent.awg_customers import snapshot
                        if snapshot(record)[2]:
                            raise RuntimeError('Remove persistent pilot peers through the controller before deleting this node interface.')
                    warning = delete_interface(record, finalize=finalize)
                    result = status()
                    if warning:
                        result['warning'] = warning
                    return result
                elif action == 'restart':
                    command('systemctl','stop',unit(name),timeout=20)
                    command('systemctl','start',unit(name),timeout=50)
                else:
                    command('systemctl',action,unit(name),timeout=50)
            else:
                raise ValueError('Unsupported interface operation.')
            return status()
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action',choices=('check','configure','cleanup'))
    parser.add_argument('name')
    args = parser.parse_args()
    try:
        if args.action=='check':
            record = read_record(args.name)
            if (directory()/('.customer-operation-'+record['name'])).exists():
                raise RuntimeError('Interrupted AWG peer operation; offline review required.')
            if protocols.selection()!=record['generation']:
                raise RuntimeError('Prepared generation mismatch.')
            conflict(record)
        elif args.action == 'cleanup':
            record = read_record(args.name)
            if record.get('managed'):
                forwarding(record, False)
        else:
            configure(name_of(args.name))
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        parser.exit(1,str(exc)+'\n')


if __name__=='__main__':
    main()
