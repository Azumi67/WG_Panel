"""Small, dependency-free policy for the independently installed node agent."""
import hmac

PLACEHOLDERS = {'change-me', 'changeme', 'your-node-api-key', 'your-api-key', 'change_me'}


def credentials_match(configured, authorization, x_api_key):
    want = (configured or '').strip()
    if not want or want.casefold() in PLACEHOLDERS or want.startswith('#'):
        return False
    if not all(isinstance(v, str) and len(v) <= 8192 for v in (authorization, x_api_key)):
        return False
    parts = authorization.strip().split(None, 1)
    if parts and (len(parts) != 2 or parts[0].lower() != 'bearer' or not parts[1].strip()):
        return False
    bearer = parts[1].strip() if parts else ''
    header = x_api_key.strip()
    if bearer and header and not hmac.compare_digest(bearer.encode(), header.encode()):
        return False
    supplied = bearer or header
    return bool(supplied and hmac.compare_digest(supplied.encode(), want.encode()))


def request_limit(path):
    
    if path == '/api/backup/wg/restore':
        return 64 * 1024 * 1024
    if path == '/api/content-protection/import-list':
        return 20 * 1024 * 1024
    return 16 * 1024 * 1024




import hashlib
import ipaddress
import json
import re

_ENDPOINTS = {
    'node_healthz': {'GET':'status.read'}, 'health': {'GET':'status.read'},
    'node_protocol_status': {'GET':'status.read'}, 'node_system_version': {'GET':'status.read'},
    'node_system_update_status': {'GET':'status.read'},
    'interfaces': {'GET':'network.read'}, 'iface_availableIPS': {'GET':'network.read'},
    'iface_pubkey': {'GET':'network.read'}, 'agent_iface_logs': {'GET':'network.read','DELETE':'network.manage'},
    'peers': {'GET':'peers.read'}, 'add_peer': {'POST':'peers.write'},
    'enable_peer': {'POST':'peers.write'}, 'disable_peer': {'POST':'peers.write'},
    'delete_peer': {'DELETE':'peers.write'}, 'reset_peer_data': {'POST':'peers.write'},
    'create_interface': {'POST':'network.manage'}, 'iface_up': {'POST':'network.manage'},
    'iface_down': {'POST':'network.manage'}, 'iface_delete': {'DELETE':'network.manage'},
    'node_awg_interfaces': {'GET':'network.read','POST':'network.manage'},
    'node_awg_customers': {'GET':'peers.read','POST':'peers.write'},
    'node_operations_diagnostic': {'GET':'host.maintain'}, 'node_operations_peer_diagnostic': {'POST':'host.maintain'},
    'node_operations_repair': {'POST':'host.maintain'}, 'node_operations_rollback': {'POST':'host.maintain'},
    'node_protocol_prepare': {'POST':'host.maintain'}, 'node_system_update_start': {'POST':'host.maintain'},
    'node_backup_wg': {'GET':'backup.export'}, 'node_restore_wg': {'POST':'backup.restore'},
    'node_traffic_control_status': {'GET':'policy.read'}, 'node_traffic_control_apply': {'POST':'policy.write'},
    'traffic_control_test': {'POST':'policy.write'}, 'traffic_control_test_destination': {'POST':'policy.write'},
    'node_content_protection': {'GET':'policy.read','POST':'policy.write'},
}
SCOPES = frozenset(scope for methods in _ENDPOINTS.values() for scope in methods.values())


def endpoint_scope(endpoint, method):
    return _ENDPOINTS.get(endpoint, {}).get('GET' if method == 'HEAD' else method)


def _supplied(authorization, header):
    if not all(isinstance(v,str) and len(v)<=8192 for v in (authorization,header)):
        return ''
    parts = authorization.strip().split(None,1)
    if parts and (len(parts)!=2 or parts[0].lower()!='bearer' or not parts[1].strip()):
        return ''
    bearer = parts[1].strip() if parts else ''
    header = header.strip()
    if bearer and header and not hmac.compare_digest(bearer.encode(),header.encode()):
        return ''
    return bearer or header


def allowed_source(raw, allowlist):
    if not allowlist.strip():
        return True
    try:
        addr = ipaddress.ip_address(raw)
        nets = [ipaddress.ip_network(x.strip(),strict=False) for x in allowlist.split(',')]
        return bool(nets) and any(addr in n for n in nets)
    except (ValueError,TypeError):
        return False


def authorize(configured, authorization, header, endpoint, method, *, registry='{}', legacy=True):
    scope = endpoint_scope(endpoint,method)
    secret = _supplied(authorization,header)
    if not secret or not scope:
        return False
    
    try:
        entries = json.loads(registry or '{}')
        if not isinstance(entries,dict) or len(entries)>128:
            return False
        for digest, scopes in entries.items():
            if not isinstance(digest,str) or not re.fullmatch(r'[0-9a-f]{64}',digest) or not isinstance(scopes,list) or not all(isinstance(s,str) and s in SCOPES for s in scopes):
                return False
        digest = hashlib.sha256(secret.encode()).hexdigest()
        if digest in entries:
            return scope in entries[digest]
    except (ValueError,TypeError):
        return False
    return legacy and credentials_match(configured,authorization,header)
