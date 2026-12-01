import ipaddress
import os
import re
import time
from contextlib import contextmanager
from pathlib import Path
import subprocess

from agent import awg_interfaces as awg, protocols
from panel_core import awg_backup as backup
from panel_core.runtime_counters import read_awg_counters, handshake_window
from panel_core.awg_runtime import runtime_lock

CAPABILITY = 'awg-customer-lifecycle-v1'


def enabled():
    return os.environ.get('WG_NODE_AWG_PILOT', '').lower() in ('1', 'true', 'yes')


def pending(name):
    return awg.directory()/('.customer-operation-'+awg.name_of(name))


def snapshot(record):
    path = awg.directory()/record['name']
    files = {f: backup.private_bytes(path/f) for f in backup.FILES}
    parsed, key, peers, active = backup.validate_record(record['name'], files)
    if parsed != record:
        raise RuntimeError('AWG configuration changed; retry.')
    validate_peer_inventory(record, peers)
    return files, key, peers, active


def validate_peer_inventory(record, peers):
    occupied = set()
    iface = ipaddress.ip_interface(record['address'])
    reserved = {iface.ip, iface.network.network_address, iface.network.broadcast_address}
    for ips, _ in peers.values():
        if len(ips) != 1 or occupied.intersection(ips) or any(ipaddress.ip_network(ip).network_address in reserved for ip in ips):
            raise ValueError('AWG peer address inventory is ambiguous.')
        occupied.update(ips)


def allocate(record, peers, public, requested=None):
    interface = ipaddress.ip_interface(record['address'])
    used = {ipaddress.ip_network(ip).network_address for k,(ips,_) in peers.items() if k != public for ip in ips}
    used.add(interface.ip)
    if requested:
        try:
            if not isinstance(requested, str) or len(requested)>32:
                raise ValueError
            addr = ipaddress.ip_interface(requested).ip
            if addr.version != 4 or addr not in interface.network or addr in (interface.network.network_address,interface.network.broadcast_address):
                raise ValueError
        except ValueError:
            raise ValueError('Invalid client address for this AWG interface.') from None
        if addr in used:
            raise ValueError('AWG client address already in use.')
        return addr
    if public in peers:
        return ipaddress.ip_network(next(iter(peers[public][0]))).network_address
    for addr in interface.network.hosts():
        if addr not in used:
            return addr
    raise ValueError('AWG address pool exhausted.')


def peer_fields(record, peers, public, data):
    addr = allocate(record, peers, public, data.get('host_cidr'))
    fields = dict(peers[public][1]) if public in peers else {}
    fields.update(PublicKey=[public], AllowedIPs=[f'{addr}/32'])
    if 'persistent_keepalive' in data:
        keep = data['persistent_keepalive']
        if type(keep) is not int or not 0 <= keep <= 65535:
            raise ValueError('Invalid keepalive.')
        fields['PersistentKeepalive'] = [str(keep)]
    if 'endpoint' in data:
        endpoint = data['endpoint']
        if not isinstance(endpoint,str) or (endpoint and (not re.fullmatch(r'(?:[A-Za-z0-9_.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}',endpoint) or not 1 <= int(endpoint.rsplit(':',1)[1]) <= 65535)):
            raise ValueError('Invalid peer endpoint.')
        if endpoint:
            fields['Endpoint'] = [endpoint]
        else:
            fields.pop('Endpoint',None)
    return frozenset({f'{addr}/32'}), fields


def binary(record):
    if protocols.selection() != record['generation']:
        raise RuntimeError('Install the matching AWG runtime.')
    return str(protocols.ROOT/record['generation']/'bin'/'awg')


def live_peers(record):
    output = awg.command(binary(record),'show',record['name'],'allowed-ips')
    result = {}
    for line in output.splitlines():
        parts=line.split()
        if len(parts)<2 or not backup.key_valid(parts[0]) or parts[0] in result:
            raise RuntimeError('Invalid live AWG peer inventory.')
        result[parts[0]]=frozenset(str(ipaddress.ip_network(ip.strip(),strict=True)) for field in parts[1:] for ip in field.split(',') if ip.strip())
    return result


def verify_live(record, peers):
    if live_peers(record) != {k:ips for k,(ips,_) in peers.items()}:
        raise RuntimeError('AWG runtime and persistent peer inventory differ.')


def runtime_state(record):
    state=awg.active(record['name'])
    if state not in ('active','inactive'):
        raise RuntimeError('AWG service state is unavailable or busy.')
    if state=='inactive' and Path('/sys/class/net',record['name']).exists():
        raise RuntimeError('An unexpected live interface exists.')
    return state


def counter_rows(record, peers, active, *, include_epoch=True):
    if runtime_state(record) != 'active':
        return {'runtime_available':False,'peers':[]}
    from agent import awg_outage_guard as outage
    invocation = outage.epoch(record) if include_epoch and record['name'] in outage.selected() else None
    verify_live(record, active)
    transfers, handshakes = read_awg_counters(subprocess,binary(record),record['name'])
    if set(transfers)!=set(active) or set(handshakes)!=set(active):
        raise RuntimeError('AWG runtime counters changed during the sample.')
    now=int(time.time()); rows=[]
    for key,(ips,_) in active.items():
        rx,tx=transfers[key]; hs=handshakes[key]
        state='online' if 0<hs<=now and now-hs<=handshake_window() else 'offline'
        rows.append(dict(id=key,public_key=key,iface=record['name'],allowed_ips=','.join(sorted(ips)),rx_bytes=rx,tx_bytes=tx,rx_mib=round(rx/1048576,2),tx_mib=round(tx/1048576,2),latest_handshake=hs,conn_status=state,status=state))
    if invocation is not None:
        if outage.epoch(record) != invocation:
            raise RuntimeError('AWG invocation changed during counter sample.')
        for row in rows:
            row['runtime_epoch'] = invocation
    return {'runtime_available':True,'peers':rows}


def validate_mutation(record, data):
    _, _, peers, active = snapshot(record)
    action, public = data['action'], data['public_key']
    if action in ('enable', 'disable') and public not in peers:
        raise LookupError('AWG peer not found.')
    if action in ('add', 'enable'):
        from agent import awg_outage_guard as outage
        stored = outage.read(record)
        if stored and stored.get('reservation_bound') is True:
            raise RuntimeError('Bound AWG quota reservation requires offline review before peer changes.')
        peer_fields(record, peers, public, data)
    if runtime_state(record) == 'active':
        verify_live(record, active)


def apply(record, data):
    name=record['name']; folder=awg.directory()/name
    action=data.get('action'); public=data.get('public_key')
    if action not in ('add','enable','disable','delete') or not backup.key_valid(public):
        raise ValueError('Invalid AWG peer action or public key.')
    files,key,peers,active=snapshot(record)
    state=runtime_state(record)
    before_transfer = None
    if state=='active':
        verify_live(record,active)
        if action in ('disable','delete') and public in active:
            from agent import awg_outage_guard as outage
            before_epoch = outage.epoch(record) if name in outage.selected() else None
            transfers, handshakes = read_awg_counters(subprocess,binary(record),name)
            if public not in transfers:
                raise RuntimeError('AWG peer counters unavailable; retry.')
            before_transfer = dict(zip(('rx_bytes','tx_bytes'),transfers[public]))
            if before_epoch is not None:
                if outage.epoch(record) != before_epoch:
                    raise RuntimeError('AWG generation changed during final counter sample.')
                before_transfer['runtime_epoch'] = before_epoch
    new_peers=dict(peers); new_active=dict(active)
    if action=='add':
        new_peers[public]=peer_fields(record,peers,public,data)
        if public not in peers or public in active:
            new_active[public]=new_peers[public]
    elif action=='enable':
        if public not in peers:
            raise LookupError('AWG peer not found.')
        new_peers[public]=peer_fields(record,peers,public,data)
        new_active[public]=new_peers[public]
    elif action=='disable':
        if public not in peers:
            raise LookupError('AWG peer not found.')
        new_active.pop(public,None)
    else:
        new_active.pop(public,None);new_peers.pop(public,None)
    runtime,panel=awg.managed_configs(record,key)
    generated={'panel.conf':backup.peer_config(panel,new_peers),'runtime.conf':backup.peer_config(runtime,new_active)}
    backup.validate_record(name,dict(files,**generated))
    response={'ok':True,'iface':name,'public_key':public,'enabled':public in new_active,'deleted':action=='delete'}
    if before_transfer is not None:
        response['before_transfer'] = before_transfer
    if public in new_peers:
        response['host_cidr']=next(iter(new_peers[public][0]))
    if new_peers==peers and new_active==active:
        return dict(response,unchanged=True)
    marker=pending(name)
    awg.put(marker,'Peer transaction interrupted; review persistent and runtime state before restart.\n',0o600)
    try:
        for filename,content in generated.items():
            awg.atomic_replace(folder/filename,content.decode(),0o600)
        if state=='active':
            awg.command(binary(record),'syncconf',name,str(folder/'runtime.conf'))
            verify_live(record,new_active)
    except BaseException:
        try:
            for filename in generated:
                awg.atomic_replace(folder/filename,files[filename].decode(),0o600)
            if state=='active':
                awg.command(binary(record),'syncconf',name,str(folder/'runtime.conf'))
                verify_live(record,active)
            marker.unlink()
            awg.sync_directory(marker.parent)
        except Exception:
            try: awg.command('systemctl','stop',awg.unit(name),timeout=50)
            except Exception: pass
            raise RuntimeError('AWG peer transaction requires offline recovery; interface stop attempted.') from None
        raise
    marker.unlink()
    awg.sync_directory(marker.parent)
    return response


@contextmanager
def guard(name, node_guard, *, allow_pending=False):
    from scripts.deployment import deployment_lock
    protocols.web_preflight(node=True)
    with deployment_lock(protocols.PANEL_ROOT), node_guard(), runtime_lock(name):
        if protocols.job_active() or (not allow_pending and (pending(name).exists() or pending(name).is_symlink())):
            raise RuntimeError('AWG maintenance or interrupted peer operation needs review.')
        record=awg.read_record(name)
        if not record.get('managed'):
            raise RuntimeError('Legacy test interfaces cannot host persistent peers.')
        awg.service_owned(record)
        yield record


def catalog(node_guard, public=None):
    """Inventory from authoritative files. No private keys leave the node."""
    from panel_core.remote_awg import validate_catalog_row, valid_key
    if public is not None and not valid_key(public):
        raise ValueError('Invalid peer key.')
    rows, matches = [], []
    for record in awg.records():
        if not record.get('managed'):
            continue
        name = record['name']
        with guard(name, node_guard) as current:
            _, key, peers, active = snapshot(current)
            if public is not None:
                if public in peers:
                    matches.append(name)
                continue
            row = dict(protocol='amneziawg',managed=True,name=name,generation=current['generation'],
                       address=current['address'],listen_port=current['port'],
                       public_key=awg.command(binary(current),'pubkey',input=key+'\n'),
                       awg_parameters=awg.parameters(current),is_up=runtime_state(current)=='active',peer_count=len(peers))
            rows.append(validate_catalog_row(row))
    if public is not None:
        if len(matches)>1:
            raise RuntimeError('Ambiguous remote AWG peer identity.')
        return {'iface':matches[0] if matches else None}
    return {'interfaces':rows}


def dispatch(data, node_guard):
    if not enabled():
        raise RuntimeError('Remote AWG lifecycle pilot is disabled.')
    if not isinstance(data,dict):
        raise ValueError('Invalid payload.')
    if data.get('action') == 'catalog':
        return catalog(node_guard)
    if data.get('action') == 'locate':
        if not data.get('public_key'):
            raise ValueError('Peer key required.')
        return catalog(node_guard, data['public_key'])
    name=awg.name_of(data.get('iface'))
    with guard(name,node_guard) as record:
        action=data.get('action')
        if action in ('inventory','counters','available_ips'):
            _,key,peers,active=snapshot(record)
            if action=='counters':
                return counter_rows(record,peers,active)
            if action=='available_ips':
                iface=ipaddress.ip_interface(record['address']); used={iface.ip}
                used.update(ipaddress.ip_network(ip).network_address for ips,_ in peers.values() for ip in ips)
                from itertools import islice
                return {'available_ips':list(islice((f'{ip}/{iface.network.prefixlen}' for ip in iface.network.hosts() if ip not in used),512))}
            return dict(protocol='amneziawg',generation=record['generation'],iface=name,address=record['address'],listen_port=record['port'],public_key=awg.command(binary(record),'pubkey',input=key+'\n'),awg_parameters=awg.parameters(record),peers=[dict(public_key=k,allowed_ips=','.join(sorted(ips)),enabled=k in active) for k,(ips,_) in peers.items()])
        if action == 'outage_checkpoint':
            from agent import awg_outage_guard as outage
            if name not in outage.selected():
                raise ValueError('Outage guard not enabled.')
            _, key, peers, active = snapshot(record)
            live_state = runtime_state(record)
            if live_state == 'active':
                verify_live(record, active)
            state = outage.read(record)
            evidence = {}
            if state:
                policies = outage.validate_rows(state.get('peers', []))
                for public, entry in state.get('suspended', {}).items():
                    if public in peers and public not in active:
                        evidence[public] = dict(raw_total=entry['raw_total'], suspended=True)
                if live_state == 'inactive':
                    for public, raw in state.get('last_observed', {}).items():
                        if public in peers and public in policies:
                            evidence.setdefault(public, dict(raw_total=raw, suspended=False))
            return dict(iface=name, public_key=awg.command(binary(record),'pubkey',input=key+'\n'), epoch=(state or {}).get('epoch'), peers=evidence)
        if action in ('outage_grant','outage_status'):
            from agent import awg_outage_guard as outage
            if action == 'outage_status':
                return {'iface':name,'selected':name in outage.selected(),'grant':outage.read(record)}
            return outage.grant(record,data)
        from agent import awg_receipts
        if action in ('add', 'enable'):
            from agent import awg_outage_guard as outage
            stored = outage.read(record)
            if stored and (stored.get('state') == 'tripped' or data.get('public_key') in stored.get('suspended', {})):
                raise RuntimeError('AWG outage suspension requires local accounting review before enabling peers.')
        def verify(result):
            if result.get('iface') != name or not backup.key_valid(result.get('public_key')):
                return False
            _, _, peers, active = snapshot(record)
            if runtime_state(record) == 'active':
                verify_live(record, active)
            public = result['public_key']
            if result.get('deleted') is True:
                return awg_receipts.fingerprint({'absent':public}) if public not in peers else None
            if (public not in peers or result.get('enabled') is not (public in active)
                    or result.get('host_cidr') != next(iter(peers[public][0]))):
                return None
            ips, fields = peers[public]
            return awg_receipts.fingerprint({'ips':sorted(ips),'fields':fields,'enabled':public in active})
        if action == 'receipt':
            return awg_receipts.lookup(record, data.get('operation_id'), data.get('digest'), verify)
        if action not in awg_receipts.MUTATIONS or not backup.key_valid(data.get('public_key')):
            raise ValueError('Invalid AWG peer action or public key.')
        return awg_receipts.execute(record, data, apply, verify, preflight=validate_mutation)
