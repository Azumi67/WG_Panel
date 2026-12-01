"""Opt-in controller compatibility bridge for managed AWG nodes.

Never infer the protocol from a user-provided interface name. The authenticated
node catalog and persisted mirror are the authority. No transparent fallback
from a known AWG operation to a WireGuard mutation.
"""
import os
import re
import json
import ipaddress
import base64
from urllib.parse import urlsplit, parse_qs, unquote

CAPABILITY = 'awg-controller-bridge-v1'
PATH = '/api/system/awg-customers'


def enabled(node):
    return str(getattr(node, 'id', '')) in {s.strip() for s in os.getenv('WG_PANEL_REMOTE_AWG_NODES', '').split(',') if s.strip()}


def valid_key(key):
    try:
        return isinstance(key, str) and len(key) == 44 and base64.b64encode(base64.b64decode(key, validate=True)).decode() == key
    except (ValueError, TypeError):
        return False


def validate_catalog_row(row):
    from agent.awg_interfaces import validate_settings
    if not isinstance(row, dict) or row.get('protocol') != 'amneziawg' or row.get('managed') is not True:
        raise ValueError('Not a managed remote AWG interface.')
    name = row.get('name')
    if not isinstance(name, str) or not re.fullmatch(r'awg[a-z0-9_-]{1,11}', name):
        raise ValueError('Invalid remote AWG interface name.')
    generation = row.get('generation')
    if generation not in ('2.0', '3.1') or not valid_key(row.get('public_key')):
        raise ValueError('Invalid remote AWG identity.')
    address = ipaddress.ip_interface(row['address'])
    port = row.get('listen_port')
    if address.version != 4 or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid remote AWG network.')
    params = validate_settings({'generation': generation}, row.get('awg_parameters'))
    return {'protocol':'amneziawg', 'managed':True, 'generation':generation, 'name':name, 'iface':name,
            'address':str(address), 'listen_port':port, 'public_key':row['public_key'], 'awg_parameters':params,
            'is_up':row.get('is_up') is True, 'mtu':1280, 'available_ips':[], 'ips_deferred':True,
            'peer_count':row.get('peer_count') if type(row.get('peer_count')) is int and row['peer_count']>=0 else None}


def mirror_metadata(iface):
    raw = getattr(iface, 'remote_awg', None)
    if not raw or not getattr(iface, 'node_id', None):
        return None
    data = json.loads(raw)
    return validate_catalog_row(data)


def is_remote(iface):
    return bool(getattr(iface, 'node_id', None) and getattr(iface, 'remote_awg', None))


def set_mirror(iface, row):
    if not row or row.get('protocol') != 'amneziawg':
        if is_remote(iface):
            raise ValueError('Trusted remote AWG inventory required; refresh node status.')
        return
    current = validate_catalog_row(row)
    old = mirror_metadata(iface)
    if old and any(old[k] != current[k] for k in ('name','generation','public_key','address','listen_port','awg_parameters')):
        raise ValueError('Remote AWG identity or settings changed; review the existing customer configurations.')
    current['is_up'] = False
    current.pop('peer_count',None)
    iface.remote_awg = json.dumps(current, sort_keys=True)


def synchronize_mirror(node, row):
    """Register an authoritative catalog row for normal admin plan assignment."""
    from models import InterfaceConfig, Peer, db
    if not enabled(node):
        raise ValueError('Remote AWG controller access is disabled.')
    row = validate_catalog_row(row)
    name=f"n{node.id}:{row['name']}"
    mirror=InterfaceConfig.query.filter_by(name=name,node_id=node.id).first()
    if mirror is None:
        if row.get('peer_count') != 0:
            raise ValueError('New remote AWG mirrors require an empty node peer inventory. Review pilot peers first.')
        mirror=InterfaceConfig(name=name,node_id=node.id,path=f"remote-awg:{row['name']}",address=row['address'],
                               listen_port=row['listen_port'],private_key='(remote)',public_key=row['public_key'],mtu=1280)
        db.session.add(mirror)
    elif not is_remote(mirror) and (row.get('peer_count') != 0 or Peer.query.filter_by(iface_id=mirror.id).first() is not None):
        raise ValueError('Existing WireGuard mirror cannot be converted while peers exist.')
    set_mirror(mirror,row)
    mirror.address,mirror.listen_port,mirror.public_key=row['address'],row['listen_port'],row['public_key']
    mirror.path=f"remote-awg:{row['name']}"
    db.session.flush()
    return mirror


class Bridge:
    def __init__(self, node, get, post, delete, known_interface, known_peer):
        self.node, self.get, self.post, self.delete = node, get, post, delete
        self.known_interface, self.known_peer = known_interface, known_peer
        self.receipts = False

    def catalog(self, timeout):
        if not enabled(self.node):
            return {}
        result = self.get(PATH, timeout=timeout)
        if not isinstance(result, dict) or result.get('controller_capability') != CAPABILITY or result.get('pilot_enabled') is not True:
            raise RuntimeError('Remote AWG controller capability unavailable; update and enable the node.')
        self.receipts = result.get('mutation_receipts') == 'awg-mutation-receipt-v1'
        result = self.post(PATH, {'action':'catalog'}, timeout=timeout)
        if not isinstance(result, dict) or not isinstance(result.get('interfaces'), list):
            raise RuntimeError('Remote AWG catalog unavailable.')
        rows = {}
        for raw in result['interfaces']:
            row = validate_catalog_row(raw)
            if row['name'] in rows:
                raise ValueError('Duplicate remote AWG interface.')
            rows[row['name']] = row
        return rows

    def target(self, name, timeout):
        if not name:
            return None
        known = self.known_interface(name)
        if not enabled(self.node):
            if is_remote(known):
                raise RuntimeError('Remote AWG controller access is disabled.')
            return None
        row = self.catalog(timeout).get(name)
        if is_remote(known):
            if row is None:
                raise RuntimeError('Managed remote AWG interface unavailable.')
            old = mirror_metadata(known)
            if any(old[k] != row[k] for k in ('generation','public_key','address','listen_port','awg_parameters')):
                raise RuntimeError('Remote AWG identity changed; review required.')
        return row

    def call(self, name, action, timeout, **payload):
        request = {**payload,'iface':name,'action':action}
        mutation = action in ('add','enable','disable','delete')
        if mutation and self.receipts:
            import uuid
            from agent.awg_receipts import fingerprint
            operation_id = uuid.uuid4().hex
            request['operation_id'] = operation_id
            try:
                response = self.post(PATH, request, timeout=timeout)
                if not isinstance(response, dict) or response.get('ok') is not True:
                    raise RuntimeError('Node mutation response unavailable.')
            except Exception:
                try:
                    receipt = self.post(PATH, {'action':'receipt','iface':name,
                        'operation_id':operation_id,'digest':fingerprint(request)}, timeout=min(timeout,6))
                    if (not isinstance(receipt,dict) or receipt.get('state') != 'confirmed'
                            or receipt.get('operation_id') != operation_id):
                        raise RuntimeError('Receipt unavailable.')
                    response = receipt['result']
                except Exception:
                    raise RuntimeError('Remote AWG operation outcome uncertain; review before retrying. Reference: '+operation_id) from None
        else:
            response = self.post(PATH, request, timeout=timeout)
        if not isinstance(response, dict):
            raise RuntimeError('Invalid remote AWG response.')
        if action in ('add','enable','disable','delete'):
            if response.get('ok') is not True or response.get('iface') != name or response.get('public_key') != payload.get('public_key'):
                raise RuntimeError('Remote AWG mutation was not confirmed.')
            if action in ('enable','disable') and response.get('enabled') is not (action=='enable'):
                raise RuntimeError('Remote AWG access state was not confirmed.')
            if action=='delete' and response.get('deleted') is not True:
                raise RuntimeError('Remote AWG deletion was not confirmed.')
        return response

    def read(self, path, timeout):
        url = urlsplit(path); parts = url.path.strip('/').split('/')
        if url.path == '/api/interfaces' and enabled(self.node):
            base = self.get(path, timeout=timeout)
            if not isinstance(base, dict) or not isinstance(base.get('interfaces'), list):
                raise RuntimeError('Invalid node interface catalog.')
            rows = self.catalog(timeout)
            existing = {x.get('name') for x in base['interfaces'] if isinstance(x,dict)}
            if existing.intersection(rows):
                raise RuntimeError('WireGuard and AWG interface name collision.')
            fast = parse_qs(url.query).get('fast') == ['1']
            for row in rows.values():
                if not fast:
                    row['available_ips'] = self.call(row['name'],'available_ips',timeout)['available_ips']
                    row['ips_deferred'] = False
            return dict(base, interfaces=base['interfaces']+list(rows.values()))
        if url.path == '/api/peers':
            name = parse_qs(url.query).get('iface',[''])[0]
            if name and self.target(name,timeout):
                result = self.call(name,'counters',timeout)
                from panel_core.node_counters import validated_peer_rows
                if result.get('runtime_available') is True:
                    validated_peer_rows(result.get('peers'),name)
                else:
                    return {'runtime_available':False,'peers':[]}
                return result
            if not name and enabled(self.node):
                base = self.get(path,timeout=timeout)
                if not isinstance(base,dict) or not isinstance(base.get('peers'),list):
                    raise RuntimeError('Invalid remote peer response.')
                rows = list(base['peers']); available=base.get('runtime_available') is not False
                for name in self.catalog(timeout):
                    result=self.call(name,'counters',timeout)
                    if result.get('runtime_available') is not True:
                        available=False
                        continue
                    from panel_core.node_counters import validated_peer_rows
                    rows.extend(validated_peer_rows(result.get('peers'),name).values())
                return dict(base,peers=rows,runtime_available=available)
        if len(parts)==4 and parts[:2]==['api','iface'] and parts[3] in ('available_ips','pubkey'):
            name=unquote(parts[2]); row=self.target(name,timeout)
            if row:
                return self.call(name,'available_ips',timeout) if parts[3]=='available_ips' else {'public_key':row['public_key']}
        return self.get(path,timeout=timeout)

    def mutate(self,path,payload,timeout,delete=False):
        original_payload=payload
        parts=urlsplit(path).path.strip('/').split('/')
        if parts[:2] not in (['api','peers'],['api','peer'],['api','iface']):
            return (self.delete if delete else self.post)(path,original_payload,timeout=timeout)
        payload=dict(payload or {})
        if parts==['api','peers','add']:
            name=payload.get('iface')
            row = self.target(name,timeout)
            if row:
                if not is_remote(self.known_interface(name)):
                    raise RuntimeError('Synchronize the trusted remote AWG interface mirror first.')
                if not valid_key(payload.get('public_key')):
                    raise ValueError('Invalid remote AWG peer key.')
                fields={k:payload[k] for k in ('public_key','host_cidr','persistent_keepalive','endpoint') if k in payload}
                result = self.call(name,'add',timeout,**fields)
                assigned = ipaddress.ip_interface(result.get('host_cidr', ''))
                net = ipaddress.ip_interface(row['address'])
                if assigned.version != 4 or assigned.network.prefixlen != 32 or assigned.ip not in net.network or assigned.ip in (net.ip,net.network.network_address,net.network.broadcast_address):
                    raise RuntimeError('Node returned an invalid assigned AWG address.')
                return result
        if delete and len(parts)==3 and parts[:2]==['api','iface'] and self.target(unquote(parts[2]),timeout):
            raise RuntimeError('Use AmneziaWG maintenance for remote AWG interface deletion.')
        if len(parts)==4 and parts[:2]==['api','iface'] and parts[3] in ('up','down'):
            name=unquote(parts[2])
            if self.target(name,timeout):
                result=self.post('/api/system/awg-interfaces',{'name':name,'action':'start' if parts[3]=='up' else 'stop','confirmed':True},timeout=timeout)
                state=next((x.get('state') for x in result.get('interfaces',[]) if x.get('name')==name),None)
                if state != ('active' if parts[3]=='up' else 'inactive'):
                    raise RuntimeError('Remote AWG service state not confirmed.')
                return {'ok':True,'name':name,'is_up':parts[3]=='up'}
        if parts[:2]==['api','peer'] and len(parts)>=3:
            action='delete' if delete else parts[-1]
            if action in ('delete','enable','disable','reset_data'):
                key=unquote('/'.join(parts[2:] if delete else parts[2:-1]))
                known=self.known_peer(key)
                bound_name = known.name.split(':',1)[-1] if known is not None else None
                if is_remote(known) and payload.get('iface') not in (None, '', bound_name):
                    raise RuntimeError('Remote AWG peer interface does not match the controller record.')
                name=payload.get('iface') or bound_name
                row=self.target(name,timeout) if name else None
                if not name and enabled(self.node):
                    found=self.post(PATH,{'action':'locate','public_key':key},timeout=timeout)
                    if not isinstance(found,dict) or 'iface' not in found:
                        raise RuntimeError('Remote peer location unavailable.')
                    name=found['iface']; row=self.target(name,timeout) if name else None
                if row:
                    if action=='reset_data':
                        result=self.call(name,'counters',timeout)
                        from panel_core.node_counters import validated_peer_rows, transfer_bytes
                        if result.get('runtime_available') is not True:
                            raise RuntimeError('Remote AWG counters unavailable.')
                        entry=validated_peer_rows(result.get('peers'),name).get(key)
                        if entry is None:
                            raise RuntimeError('Remote AWG peer counters unavailable.')
                        rx,tx=transfer_bytes(entry)
                        return {'ok':True,'reset_supported':True,'rx_bytes':rx,'tx_bytes':tx,'total_bytes':rx+tx, **({'runtime_epoch':entry['runtime_epoch']} if 'runtime_epoch' in entry else {})}
                    fields={k:payload[k] for k in ('host_cidr','persistent_keepalive','endpoint') if k in payload}
                    result=self.call(name,action,timeout,public_key=key,**fields)
                    if action=='delete': result.update(runtime_removed=True,config_removed=True)
                    return result
        return (self.delete if delete else self.post)(path,original_payload,timeout=timeout)
