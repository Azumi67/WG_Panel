"""Explicit controller API grants. Unknown endpoints and methods are denied.

Root-managed policy is loaded from the environment, not from browser input.
The legacy key has a deliberately limited compatibility role. Named keys are
independent of reseller application credentials and of node-agent keys.
"""
import hashlib
import hmac
import json
import re
from functools import lru_cache
from types import MappingProxyType
from panel_core.application_limits import permits



_GROUPS = {
    'telegram.actor': {},  
    'telegram.schedule': {},  
    'status.read': {'GET': 'healthz stats_mini api_panel_version api_timezone bot_status'},
    'network.read': {'GET': 'get_interfaces iface_settings iface_available_ips api_nodes node_ifaces api_iface_endpoint_default_get api_node_iface_endpoint_default_get endpoint_presets api_subscriptions_locations api_subscriptions_inbounds_catalog'},
    'network.control': {'POST': 'iface_updown iface_enable iface_disable'},
    'network.manage': {'POST': 'iface_settings node_ifaces api_iface_endpoint_default_apply api_node_iface_endpoint_default_apply endpoint_presets', 'PUT': 'api_iface_endpoint_default_put api_node_iface_endpoint_default_put', 'DELETE': 'iface_delete endpoint_presets'},
    'peers.read': {'GET': 'panel_peers node_peer_logs'},
    'peers.write': {'POST': 'peers_create panel_peers_bulk api_enable api_disable reset_data api_reset_timer', 'PUT': 'api_edit api_edit_node_peer', 'DELETE': 'api_delete'},
    'peers.export': {'GET': 'api_shortlink api_shortlink_by_public_key api_peer_config_by_public_key api_peer_config_qr_by_public_key node_peer_config node_peer_config_qr node_peer_shortlink', 'POST': 'api_shortlink api_shortlink_by_public_key node_peer_shortlink'},
    'subscriptions.read': {'GET': 'api_subscriptions api_subscription_get api_subscription_settings api_subscription_portal_settings'},
    'subscriptions.write': {'POST': 'api_subscriptions api_subscription_add_inbounds api_subscription_disable api_subscription_enable api_subscription_reset_data api_subscription_reset_timer', 'PUT': 'api_subscription_update', 'PATCH': 'api_subscription_patch_inbound', 'DELETE': 'api_subscription_remove_inbound api_subscription_delete'},
    'subscriptions.export': {'GET': 'api_subscription_shortlink'},
    'subscriptions.design': {'POST': 'api_subscription_settings api_subscription_template_preview api_subscription_portal_settings', 'DELETE': 'api_subscription_portal_settings'},
    'telegram.runtime': {'GET': 'tg_admins_get tg_settings_get tg_team_access', 'POST': 'tg_heartbeat tg_adminlog tg_settings_post'},
    'audit.read': {'GET': 'admin_logs'},
    'audit.write': {'POST': 'admin_logs'},
    'firewall.read': {'GET': 'http_security_settings_get http_security_events_get traffic_control_get'},
    'firewall.manage': {'POST': 'http_security_settings_post http_security_unban traffic_control_save traffic_control_apply traffic_control_test_destination'},
    'backup.read': {'GET': 'backup_get backup_last_get backup_status backup_schedule_get'},
    'backup.schedule': {'POST': 'backup_post backup_last_post backup_schedule_post'},
    'backup.export': {'GET': 'backup_db backup_settings backup_full'},
}
ROUTE_SCOPES = MappingProxyType({(endpoint, method): scope for scope, methods in _GROUPS.items()
                  for method, endpoints in methods.items() for endpoint in endpoints.split()})
SCOPES = frozenset(_GROUPS)
LEGACY_SCOPES = frozenset(SCOPES - {'network.manage','firewall.manage','subscriptions.design','audit.read','telegram.actor','telegram.schedule'})

LEGACY_EXTENSIONS = frozenset(SCOPES - LEGACY_SCOPES - {'telegram.actor','telegram.schedule'})
KEY_PATTERN = re.compile(r'wgctl\.([a-f0-9]{16})\.[A-Za-z0-9_-]{43}\Z')


def required_scope(endpoint, method):
    return ROUTE_SCOPES.get((endpoint, 'GET' if method == 'HEAD' else method))


def parse_header(headers):
    raw = (headers.get('Authorization') or '').strip()
    other = (headers.get('X-API-KEY') or '').strip()
    bearer = ''
    if raw:
        parts = raw.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != 'bearer': return None
        bearer = parts[1].strip()
        if not bearer: return None
    if bearer and other and not hmac.compare_digest(bearer.encode(), other.encode()): return None
    value = bearer or other
    return value if value and len(value) <= 256 and value.isascii() and not any(c.isspace() for c in value) else None


@lru_cache(maxsize=4)
def policy(raw, legacy_extra='', legacy_enabled='1'):
    if legacy_enabled not in ('0','1'): raise ValueError('Invalid legacy API policy.')
    extras = frozenset(x.strip() for x in legacy_extra.split(',') if x.strip())
    if not extras <= LEGACY_EXTENSIONS: raise ValueError('Invalid legacy API scope extension.')
    if len(raw) > 65536: raise ValueError('Controller credential policy is too large.')
    def unique(pairs):
        result = {}
        for k,v in pairs:
            if k in result: raise ValueError('Duplicate credential policy field.')
            result[k] = v
        return result
    rows = json.loads(raw or '{}', object_pairs_hook=unique)
    if not isinstance(rows, dict) or len(rows) > 32: raise ValueError('Invalid controller credential registry.')
    normalized = {}
    for kid,row in rows.items():
        if not re.fullmatch(r'[a-f0-9]{16}',kid) or not isinstance(row,dict) or set(row) != {'digest','scopes','limits'}:
            raise ValueError('Invalid controller credential entry.')
        digest,scopes,limits = row['digest'],row['scopes'],row['limits']
        if not isinstance(digest,str) or not re.fullmatch(r'[a-f0-9]{64}',digest): raise ValueError('Invalid credential digest.')
        if not isinstance(scopes,list) or not scopes or not all(isinstance(x,str) and x in SCOPES for x in scopes) or len(scopes)!=len(set(scopes)):
            raise ValueError('Invalid controller credential scopes.')
        
        
        from panel_core.application_limits import parse_limits
        if not isinstance(limits,dict) or set(limits)!={'expires','networks'} or not isinstance(limits['expires'],str) or not isinstance(limits['networks'],list) or not all(isinstance(x,str) for x in limits['networks']):
            raise ValueError('Invalid controller credential limits.')
        parsed = parse_limits(limits['expires'], ','.join(limits['networks']))
        normalized[kid]=(digest,frozenset(scopes),parsed)
    return MappingProxyType(normalized), (LEGACY_SCOPES | extras if legacy_enabled=='1' else frozenset())


def authenticate(value, legacy, policies, address=None):
    """Return (principal ID, grants) or None; never treat a named key as legacy."""
    if not isinstance(value,str) or not value or len(value)>256 or not value.isascii(): return None
    rows, old_grants = policies
    if value.startswith('wgctl.'):
        match=KEY_PATTERN.fullmatch(value)
        if not match: return None
        kid=match.group(1);row=rows.get(kid)
        if row and hmac.compare_digest(row[0],hashlib.sha256(value.encode()).hexdigest()) and permits(row[2],address):
            return ('controller:'+kid,row[1])
        return None
    if old_grants and isinstance(legacy,str) and legacy and hmac.compare_digest(value.encode(),legacy.encode()):
        return ('controller:legacy',old_grants)
    return None


def recent_login(until, now, *, session_seconds=28800, window=900):
    
    return type(until) is int and 0 <= now - (until-session_seconds) <= window



_PEER_SECRETS = frozenset({'shortlink','shortlink_token','private_key','preshared_key','config','configuration','config_text','qr','qr_url','qr_data','qr_png','config_url','token','url','shortlink_url','public_url'})
_SUB_SECRETS = _PEER_SECRETS | {'public_url','subscription_url'}


def without_exports(value, family):
    fields = _SUB_SECRETS if family == 'subscriptions' else _PEER_SECRETS
    if isinstance(value,dict):
        return {k:without_exports(v,family) for k,v in value.items() if k not in fields}
    if isinstance(value,list): return [without_exports(v,family) for v in value]
    return value
