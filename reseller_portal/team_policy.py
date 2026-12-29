from types import MappingProxyType

GRANTS = MappingProxyType({
    'dashboard': 'Dashboard · view server and traffic statistics',
    'peers': 'Peers · view accounts and usage',
    'peer_create': 'Peers · create single or bulk accounts',
    'peer_manage': 'Peers · edit, enable, disable and reset',
    'peer_delete': 'Peers · delete accounts',
    'peer_export': 'Peers · download configs, QR codes and access links',
    'subscriptions': 'Subscriptions · view clients and usage',
    'sub_create': 'Subscriptions · create clients',
    'sub_manage': 'Subscriptions · edit, enable, disable and reset',
    'sub_delete': 'Subscriptions · delete clients and remove locations',
    'sub_export': 'Subscriptions · copy or regenerate public links',
    'nodes': 'Nodes · view server list',
})
PAGES = (
    ('dashboard', 'index', 'Dashboard', 'house'),
    ('peers', 'users', 'Peers', 'users'),
    ('subscriptions', 'subscriptions_page', 'Subscriptions', 'credit-card'),
    ('nodes', 'nodes', 'Nodes', 'server'),
)
LEGACY = {'observer': set(), 'support': set(), 'billing': set()}
DEPENDENCIES = {
    'peer_create':'peers', 'peer_manage':'peers', 'peer_delete':'peers', 'peer_export':'peers',
    'sub_create':'subscriptions', 'sub_manage':'subscriptions', 'sub_delete':'subscriptions', 'sub_export':'subscriptions',
}
def normalize(values):
    if not isinstance(values, (list, tuple, set, frozenset)) or any(not isinstance(x,str) or x not in GRANTS for x in values):
        raise ValueError('Invalid permissions.')
    result=set(values)
    result.update(DEPENDENCIES[x] for x in tuple(result) if x in DEPENDENCIES)
    return sorted(result)

# Method-specific, never infer authority from a URL prefix or an API token.
_MAP = {
    'dashboard': {'GET': 'index api_stats stats_mini api_peer_counts'},
    'peers': {'GET': 'users panel_peers node_peers peer_logs node_peer_logs'},
    'peer_create': {'POST': 'users peers_create panel_peers_bulk node_peers'},
    'peer_manage': {'POST': 'api_enable api_disable reset_data api_reset_timer node_enable_peer node_disable_peer node_reset_peer_data_only node_reset_peer_timer_only', 'PUT': 'api_edit api_edit_node_peer'},
    'peer_delete': {'DELETE': 'api_delete node_peer_delete'},
    'peer_export': {'GET': 'api_shortlink api_shortlink_by_public_key api_peer_config_by_public_key api_peer_config_qr_by_public_key node_peer_config node_peer_config_qr node_peer_shortlink', 'POST': 'api_shortlink api_shortlink_by_public_key node_peer_shortlink'},
    'subscriptions': {'GET': 'subscriptions_page api_subscriptions api_subscription_get api_subscription_settings api_subscription_portal_settings api_subscriptions_locations api_subscriptions_inbounds_catalog'},
    'sub_create': {'POST': 'api_subscriptions'},
    'sub_manage': {'POST': 'api_subscription_add_inbounds api_subscription_disable api_subscription_enable api_subscription_reset_data api_subscription_reset_timer', 'PUT': 'api_subscription_update', 'PATCH': 'api_subscription_patch_inbound'},
    'sub_delete': {'DELETE': 'api_subscription_remove_inbound api_subscription_delete'},
    'sub_export': {'GET': 'api_subscription_shortlink', 'POST': 'api_subscription_shortlink'},
    'nodes': {'GET': 'nodes api_nodes ui_nodes node_summary'},
}
RULES=MappingProxyType({(endpoint, method): grant for grant, methods in _MAP.items() for method, endpoints in methods.items() for endpoint in endpoints.split()})
SHARED = {
    'api_timezone': frozenset(GRANTS),
    'api_panel_version': frozenset(GRANTS),
    'api_nodes': {'dashboard','peers','subscriptions','nodes'},
    'ui_nodes': {'dashboard','peers','subscriptions','nodes'},
    'get_interfaces': {'dashboard','peers','subscriptions'},
    'node_ifaces': {'dashboard','peers','subscriptions'},
    'iface_available_ips': {'peer_create','peer_manage','sub_create','sub_manage'},
    'node_iface_available_ips': {'peer_create','peer_manage','sub_create','sub_manage'},
    'endpoint_presets': {'peer_create','peer_manage','sub_create','sub_manage'},
    'api_peer_counts': {'dashboard','peers'},
}
def allowed(grants, endpoint, method):
    method='GET' if method=='HEAD' else method
    if endpoint in ('static','reseller.static'):
        return method=='GET'
    if endpoint in ('login','logout','reseller.staff_home','reseller.staff_logout','reseller.team_security'):
        return method in ('GET','POST')
    if method=='GET' and endpoint in ('user_peer_page','user_peer','userpeer_config'):
        return 'peer_export' in grants
    if method=='GET' and endpoint in ('subscription_public_page','subscription_public_api','subscription_public_config','subscription_public_inbound_config','subscription_public_inbound_qr','subscription_public_inbound_geo'):
        return 'sub_export' in grants
    if method=='GET' and set(grants).intersection(SHARED.get(endpoint,())):
        return True
    return RULES.get((endpoint,method)) in grants

def export_family(endpoint):
    if endpoint in ('panel_peers','node_peers','peers_create','panel_peers_bulk','api_edit','api_edit_node_peer'):
        return 'peer'
    if endpoint.startswith('api_subscription'):
        return 'sub'
    return None

INTERFACE_FIELDS=frozenset("id iface_id name iface protocol awg_parameters address server_cidr scope_networks listen_port mtu dns available_ips is_up endpoint_host endpoint_port endpoint_override auto_endpoint effective_endpoint endpoint_source node_id node_name reseller_assigned reseller_accounts reseller_owner access_status".split())
SECRET_FIELDS=frozenset("privatekey presharedkey psk password passwordhash apikey secret secretkey token accesstoken shortlink shortlinktoken shortlinkurl shorturl publicurl portalurl portaltoken subscriptionurl url configtoken accesslink config configurl configtext configuration qr qrurl qrdata qrpng".split())
def redact_team_data(value, hide_exports=True):
    if isinstance(value,dict):
        fields=SECRET_FIELDS if hide_exports else frozenset("privatekey presharedkey psk password passwordhash apikey secret secretkey".split())
        return {k:redact_team_data(v,hide_exports) for k,v in value.items() if ''.join(c for c in k.lower() if c.isalnum()) not in fields}
    if isinstance(value,list):return [redact_team_data(v,hide_exports) for v in value]
    return value
