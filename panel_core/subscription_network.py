"""Read-only metadata for an already authorized subscription."""


from panel_core.awg_runtime import catalog_parameters, client_option_values, is_customer_awg


def subscription_network_details(subscription, endpoint_resolver, dns_resolver):
    details = []
    interface_defaults = {}
    for link in subscription.links:
        peer = link.peer
        if peer is None:
            continue
        iface = peer.iface
        try:
            endpoint = endpoint_resolver(peer, cheap=True) or ''
        except Exception:
            endpoint = ''
        try:
            dns = dns_resolver(peer) or ''
        except Exception:
            dns = ''
        awg = is_customer_awg(iface)
        if awg and iface.id not in interface_defaults:
            interface_defaults[iface.id] = catalog_parameters(iface)
        details.append({
            'protocol': 'amneziawg' if awg else 'wireguard',
            **({
                'awg_parameters': interface_defaults[iface.id],
                'awg_client_options': client_option_values(peer),
            } if awg else {}),
            'link_id': link.id,
            'server_endpoint': endpoint,
            'effective_dns': dns,
            'mtu': peer.mtu or getattr(iface, 'mtu', None),
            'allowed_ips': peer.allowed_ips or '0.0.0.0/0, ::/0',
            'persistent_keepalive': peer.persistent_keepalive,
            'endpoint_status': 'resolved' if endpoint else 'automatic_unresolved',
        })
    return details
