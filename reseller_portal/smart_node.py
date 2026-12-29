"""Advisory remote placement from persisted inventory; never polls an agent.
The existing provisioning worker remains authoritative for address allocation,
interface availability, permissions, quota checks and rollback.
"""
from datetime import datetime
from fractions import Fraction
from ipaddress import ip_interface
from sqlalchemy import func
from models import db, InterfaceConfig, Node, Peer

FRESH_SECONDS = 180
PROTOCOLS = ('wireguard', 'amneziawg')


def capacity(address, registered):
    try:
        interface = ip_interface(address)
    except (TypeError, ValueError):
        return None
    
    if interface.version != 4 or interface.network.prefixlen >= 31:
        return None
    slots = interface.network.num_addresses - 3  
    if slots <= 0 or not 0 <= registered < slots:
        return None
    return slots, slots - registered, Fraction(registered, slots)


def recommend(protocol, allowed_ids=None, now=None, include_local=False):
    if protocol not in PROTOCOLS:
        raise ValueError('Choose WireGuard or AmneziaWG.')
    if allowed_ids is not None and not allowed_ids:
        return []
    now = now or datetime.utcnow()
    query = db.session.query(InterfaceConfig, Node).outerjoin(Node, InterfaceConfig.node_id == Node.id)
    from sqlalchemy import or_
    query = query.filter(or_(Node.enabled.is_(True), InterfaceConfig.node_id.is_(None))) if include_local else query.filter(Node.enabled.is_(True))
    if allowed_ids is not None:
        query = query.filter(InterfaceConfig.id.in_(allowed_ids))
    pairs = query.all()
    if not pairs:
        return []
    counts = dict(db.session.query(Peer.iface_id, func.count(Peer.id)).filter(Peer.iface_id.in_([i.id for i, _ in pairs])).group_by(Peer.iface_id).all())
    from panel_core.remote_awg import is_remote, enabled, mirror_metadata
    result = []
    for iface, node in pairs:
        if node is None:
            from panel_core.awg_runtime import is_awg_iface
            if ('amneziawg' if is_awg_iface(iface) else 'wireguard') != protocol:continue
            age=None
            registered=int(counts.get(iface.id,0));estimate=capacity(iface.address,registered)
            if estimate:
                slots,free,occupancy=estimate
                result.append(dict(id=iface.id,name=iface.name,node='Local server',node_id=None,age=None,registered=registered,slots=slots,free=free,occupancy=occupancy))
            continue
        if not node.last_seen:
            continue
        age = (now - node.last_seen).total_seconds()
        if not 0 <= age <= FRESH_SECONDS:
            continue
        awg = is_remote(iface)
        if ('amneziawg' if awg else 'wireguard') != protocol:
            continue
        if awg:
            if not enabled(node):
                continue
            try:
                if not mirror_metadata(iface):
                    continue
            except (ValueError, TypeError, KeyError):
                continue
        registered = int(counts.get(iface.id, 0))
        estimate = capacity(iface.address, registered)
        if not estimate:
            continue
        slots, free, occupancy = estimate
        result.append(dict(id=iface.id, name=iface.name.split(':',1)[-1], node=node.name, node_id=node.id,
                           age=int(age), registered=registered, slots=slots, free=free, occupancy=occupancy))
    return sorted(result, key=lambda row:(row['occupancy'], -row['free'], row['age'] is None, row['age'] or 0, row['id']))
