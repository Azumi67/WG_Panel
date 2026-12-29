"""Protocol-aware official client choices for public portals."""

CLIENT_FLAGS = ('show_wg_apps', 'show_awg_desktop', 'show_awg_mobile', 'show_amnezia_vpn')


def peer_protocol(peer):
    from panel_core.awg_runtime import is_customer_awg
    return 'awg' if is_customer_awg(getattr(peer, 'iface', None)) else 'wg'


def subscription_protocols(sub):
    return sorted({peer_protocol(link.peer) for link in (getattr(sub, 'links', None) or [])
                   if getattr(link, 'peer', None) is not None})


def protocol_title(protocols):
    if 'awg' in protocols:
        return 'WireGuard & AmneziaWG' if 'wg' in protocols else 'AmneziaWG'
    return 'WireGuard'
