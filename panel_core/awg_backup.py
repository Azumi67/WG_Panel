"""Local AWG archive and conservative same-host network recovery.

Only data files are archived. Never install a binary or execute a hook from a ZIP.
"""
import base64
import ipaddress
import json
import os
import re
import stat
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path

from agent import awg_interfaces as awg, protocols
from panel_core.backup_integrity import atomic_write, MAX_SMALL

META = 'meta/awg.json'
FILES = ('config.json', 'private.key', 'panel.conf', 'runtime.conf')


def is_awg_path(name, path):
    return bool(re.fullmatch(r'awg[a-z0-9_-]{1,11}', name) and Path(path) == protocols.ROOT/'interfaces'/name/'panel.conf')


def private_bytes(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > MAX_SMALL:
        raise ValueError('Unsafe AWG backup file.')
    return path.read_bytes()


def key_valid(value):
    try:
        return bool(re.fullmatch(r'[A-Za-z0-9+/]{43}=', value)) and len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        return False


def parse_conf(raw, record, key, *, panel):
    # Validate exact generated interface fields, but tolerate their ordering and comments.
    expected_runtime, expected_panel = awg.managed_configs(record, key)
    def sections(text):
        items = []
        for line in text.splitlines():
            line = line.split('#', 1)[0].strip()
            if not line:
                continue
            if line in ('[Interface]', '[Peer]'):
                items.append((line, {})); continue
            field, sep, value = line.partition('=')
            if not items or not sep or not value.strip():
                raise ValueError('Invalid AWG configuration.')
            items[-1][1].setdefault(field.strip(), []).append(value.strip())
        if not items or items[0][0] != '[Interface]' or any(s != '[Peer]' for s, _ in items[1:]):
            raise ValueError('Invalid AWG configuration sections.')
        return items
    actual = sections(raw.decode('utf-8'))
    expected = sections(expected_panel if panel else expected_runtime)[0][1]
    header = actual[0][1]
    # Older panel.conf files may lack generated hooks. They are regenerated on recovery.
    if panel and 'PostUp' not in header and 'PostDown' not in header:
        expected = {k:v for k,v in expected.items() if k not in ('PostUp','PostDown')}
    if header != expected:
        raise ValueError('AWG interface header differs from validated settings.')
    peers = {}
    for _, fields in actual[1:]:
        if set(fields) - {'PublicKey','AllowedIPs','PresharedKey','PersistentKeepalive','Endpoint'} or any(len(v)!=1 for v in fields.values()):
            raise ValueError('Unsupported AWG peer fields.')
        public = fields.get('PublicKey',[''])[0]
        if not key_valid(public) or public in peers or ('PresharedKey' in fields and not key_valid(fields['PresharedKey'][0])):
            raise ValueError('Invalid AWG peer key.')
        try:
            ips = frozenset(str(ipaddress.ip_network(x.strip(),strict=True)) for x in fields['AllowedIPs'][0].split(','))
            if not ips or any(ipaddress.ip_network(x).prefixlen != 32 or ipaddress.ip_network(x).version != 4 or not ipaddress.ip_network(x).subnet_of(ipaddress.ip_interface(record['address']).network) for x in ips):
                raise ValueError
            if 'PersistentKeepalive' in fields and not 0 <= int(fields['PersistentKeepalive'][0]) <= 65535:
                raise ValueError
            if 'Endpoint' in fields:
                endpoint=fields['Endpoint'][0]
                if not re.fullmatch(r'(?:[A-Za-z0-9_.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}',endpoint) or not 1 <= int(endpoint.rsplit(':',1)[1]) <= 65535:
                    raise ValueError
        except (ValueError, KeyError):
            raise ValueError('Invalid AWG peer address or settings.') from None
        peers[public] = (ips, fields)
    return peers


def validate_record(name, files):
    data = json.loads(files['config.json'])
    if not isinstance(data,dict):
        raise ValueError('Invalid AWG interface metadata.')
    record = awg.validate(data)
    if record['name'] != name or data.get('managed') is not True or data.get('generation') not in protocols.RELEASES:
        raise ValueError('Invalid managed AWG record.')
    record.update(generation=data['generation'],managed=True,headers=data.get('headers'),egress=data.get('egress'))
    awg.firewall_rules(record)
    if 'settings' in data:
        record['settings'] = awg.validate_settings(record,data['settings'])
    awg.parameters(record)
    key = files['private.key'].decode('ascii').strip()
    if not key_valid(key):
        raise ValueError('Invalid AWG interface key.')
    all_peers = parse_conf(files['panel.conf'],record,key,panel=True)
    enabled = parse_conf(files['runtime.conf'],record,key,panel=False)
    if any(k not in all_peers or v != all_peers[k] for k,v in enabled.items()):
        raise ValueError('AWG enabled peers do not match the panel configuration.')
    return record,key,all_peers,enabled


def collect(archive, allocation_dir=None):
    root = protocols.ROOT/'interfaces'
    if not root.exists() and not root.is_symlink():
        return 0
    if (root/'.recovery-in-progress').exists() or (root/'.recovery-in-progress').is_symlink():
        raise RuntimeError('Interrupted AWG reconstruction requires administrator review.')
    from panel_core.awg_runtime import catalog_lock, runtime_lock
    from panel_core.interface_lock import interface_lock
    # Match the interface mutation lock ordering: allocation -> catalog -> runtime.
    initial = awg.records()
    with ExitStack() as locks:
        for name in sorted(r['name'] for r in initial if r.get('managed')):
            if allocation_dir is not None:
                locks.enter_context(interface_lock(str(allocation_dir),name,timeout=5))
        locks.enter_context(catalog_lock())
        rows = awg.records()
        if {r['name'] for r in rows if r.get('managed')} != {r['name'] for r in initial if r.get('managed')}:
            raise RuntimeError('AWG interfaces changed during backup. Retry.')
        if rows and protocols.job_active():
            raise RuntimeError('AWG runtime maintenance is active; retry the backup later.')
        managed = [r for r in rows if r.get('managed')]
        for row in managed:
            locks.enter_context(runtime_lock(row['name']))
        entries = []
        for row in managed:
            name = row['name']; folder = root/name
            files = {f:private_bytes(folder/f) for f in FILES}
            validate_record(name,files)
            for f,raw in files.items():
                archive.writestr(f'awg/{name}/{f}',raw)
            entries.append({'name':name,'generation':row['generation'],'boot':awg.boot_state(name)})
        if rows:
            inventory = protocols.capabilities()['amneziawg']
            archive.writestr(META,json.dumps({'version':1,'interfaces':entries,'excluded_test_interfaces':[r['name'] for r in rows if not r.get('managed')], 'prepared_generation':inventory['prepared_generation'],'prepared_release':inventory['prepared_release']}))
        return len(entries)


def inspect(archive):
    names = set(archive.namelist())
    members = {n for n in names if n.startswith('awg/') and not n.endswith('/')}
    if META not in names:
        if members:
            raise ValueError('AWG backup metadata is missing.')
        return []
    metadata = json.loads(archive.read(META))
    if not isinstance(metadata,dict) or metadata.get('version') != 1 or not isinstance(metadata.get('interfaces'),list):
        raise ValueError('Invalid AWG backup metadata.')
    rows = metadata['interfaces']; expected = set(); seen = set(); result = []
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError('Invalid AWG backup entry.')
        name = awg.name_of(row.get('name'))
        if name in seen or row.get('generation') not in protocols.RELEASES or row.get('boot') not in ('enabled','disabled','masked','static','enabled-runtime','unknown'):
            raise ValueError('Invalid AWG backup entry.')
        seen.add(name)
        paths = {f:f'awg/{name}/{f}' for f in FILES}; expected.update(paths.values())
        if not set(paths.values()) <= members:
            raise ValueError('Incomplete AWG interface backup.')
        files = {f:archive.read(p) for f,p in paths.items()}
        record,_,_,_ = validate_record(name,files)
        if record['generation'] != row['generation']:
            raise ValueError('AWG backup generation mismatch.')
        result.append({'name':name,'generation':record['generation'],'boot':row['boot']})
    if expected != members:
        raise ValueError('Unexpected AWG backup files.')
    return result


def peer_config(header, peers, enabled=None):
    lines = [header.strip()]
    for public,(_,fields) in peers.items():
        if enabled is not None and public not in enabled:
            continue
        lines.append('[Peer]')
        lines.extend(f'{k} = {v}' for k,values in fields.items() for v in values)
    return ('\n'.join(lines)+'\n').encode()


def plan(job, archive, interfaces, peers, old_interfaces, old_peers):
    """Restore peer data only on existing stopped, identical AWG interfaces."""
    rows = inspect(archive)
    expected = {n for n,fields in interfaces.items() if is_awg_path(n,fields[0])}
    if {r['name'] for r in rows} != expected:
        raise RuntimeError('Backup must contain all local managed AWG interfaces. Use coordinated manual recovery for missing or different interfaces.')
    if not expected:
        return []
    if protocols.job_active():
        raise RuntimeError('AWG runtime maintenance is active.')
    root = job/'awg-network'; root.mkdir(mode=0o700)
    result = []
    for row in rows:
        name = row['name']; folder = protocols.ROOT/'interfaces'/name
        current_record = awg.read_record(name)
        awg.service_owned(current_record)
        if awg.active(name) != 'inactive' or Path('/sys/class/net',name).exists():
            raise RuntimeError('Stop all AWG interfaces before full network restore; do not delete them.')
        if protocols.selection() != row['generation']:
            raise RuntimeError('Install the matching AWG runtime before recovery.')
        saved_release = json.loads(archive.read(META)).get('prepared_release') or {}
        installed_release = protocols.capabilities()['amneziawg']['prepared_release']
        if saved_release and saved_release != installed_release:
            raise RuntimeError('AWG runtime release differs from the backup. Use coordinated manual recovery.')
        current = {f:private_bytes(folder/f) for f in FILES}
        saved = {f:archive.read(f'awg/{name}/{f}') for f in FILES}
        rec,key,all_peers,enabled = validate_record(name,saved)
        old_rec,old_key,old_all,old_enabled = validate_record(name,current)
        if rec != old_rec or key != old_key or interfaces[name] != old_interfaces[name]:
            raise RuntimeError('AWG interface identity or settings differ; use coordinated manual recovery.')
        path,address,port,public = interfaces[name]
        binary = str(protocols.ROOT/rec['generation']/'bin'/'awg')
        if address != rec['address'] or port != rec['port'] or awg.command(binary,'pubkey',input=key+'\n') != public:
            raise RuntimeError('AWG interface identity differs from the database.')
        def check(config, records):
            if set(config) != set(records) or any(ips != records[k][0] for k,(ips,_) in config.items()):
                raise RuntimeError('AWG peer keys or addresses do not match the database.')
        check(all_peers,peers[name]); check(old_all,old_peers[name])
        # Refuse inconsistent saved state rather than silently enable or disable customers.
        allowed = {k for k,(_,status) in peers[name].items() if status not in ('offline','blocked')}
        if set(enabled) != allowed:
            raise RuntimeError('AWG enabled peer state differs from the restored database.')
        runtime,panel = awg.managed_configs(rec,key)
        outputs = {'panel.conf':peer_config(panel,all_peers),'runtime.conf':peer_config(runtime,all_peers,allowed)}
        for f,content in outputs.items():
            old = root/f'{name}.{f}.previous'; new = root/f'{name}.{f}.restored'
            atomic_write(old,BytesIO(current[f])); atomic_write(new,BytesIO(content))
            result.append((name,folder/f,old,new))
    for folder in (root,job):
        fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    return result


def apply(plan, rollback=False):
    errors=[]
    for name,dest,old,new in plan:
        try:
            if awg.active(name) != 'inactive' or Path('/sys/class/net',name).exists():
                raise RuntimeError('AWG interface started during recovery.')
            selected = old if rollback else new
            with selected.open('rb') as source:
                atomic_write(dest,source)
            fd=os.open(dest.parent,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
            if dest.read_bytes() != selected.read_bytes():
                raise RuntimeError('AWG recovery verification failed.')
        except Exception:
            if not rollback:
                raise
            errors.append(name)
    if errors:
        raise RuntimeError('AWG network rollback requires administrator review.')


def validate_database_snapshot(archive, execute):
    """Check the AWG files against exactly the DB snapshot being archived."""
    rows = inspect(archive)
    interfaces = {r[0]:tuple(r[1:]) for r in execute('SELECT name,path,address,listen_port,private_key FROM interface_config WHERE node_id IS NULL') if is_awg_path(r[0],r[1])}
    if {r['name'] for r in rows} != set(interfaces):
        raise ValueError('AWG files and database inventory differ.')
    if not interfaces:
        return
    peers = {n:{} for n in interfaces}
    for name,public,address,status in execute('SELECT i.name,p.public_key,p.address,p.status FROM peer p JOIN interface_config i ON i.id=p.iface_id WHERE i.node_id IS NULL'):
        if name not in peers:
            continue
        if public in peers[name]:
            raise ValueError('Duplicate AWG database peer.')
        peers[name][public] = (frozenset({str(ipaddress.ip_network(ipaddress.ip_interface(address).ip))}),status)
    for row in rows:
        name = row['name']
        files = {f:archive.read(f'awg/{name}/{f}') for f in FILES}
        rec,key,all_peers,enabled = validate_record(name,files)
        _,address,port,private = interfaces[name]
        if (rec['address'],rec['port'],key) != (address,port,private):
            raise ValueError('AWG interface identity differs from the database snapshot.')
        if set(all_peers) != set(peers[name]) or any(ips != peers[name][k][0] for k,(ips,_) in all_peers.items()):
            raise ValueError('AWG peer files differ from the database snapshot.')
        expected_enabled = {k for k,(_,status) in peers[name].items() if status not in ('offline','blocked')}
        if set(enabled) != expected_enabled:
            raise ValueError('AWG enabled peer state differs from the database snapshot.')
