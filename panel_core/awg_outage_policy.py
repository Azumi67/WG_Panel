import os
import re
from panel_core.node_counters import transfer_bytes
from panel_core.remote_awg import PATH


def enabled(node_id):
    return str(node_id) in {v.strip() for v in os.getenv('WG_PANEL_AWG_OUTAGE_GUARD_NODES','').split(',') if v.strip()}


def build(name, rows, peers, forbidden, now, expiry_of, *, shared_budgets=None, expiry_limits=None, reservation_bound=False):
    """Reject unallocated shared resources, unresolved peers and invalid samples."""
    shared_budgets = shared_budgets or {}
    expiry_limits = expiry_limits or {}
    if not rows or any(p.id in forbidden for p in peers):
        return None
    mapping={p.public_key:p for p in peers}
    if len(mapping)!=len(peers) or not set(rows)<=set(mapping):
        return None
    invocation=None; result=[]
    for key,row in rows.items():
        p=mapping[key]; ep=row.get('runtime_epoch')
        if not isinstance(ep,str) or not re.fullmatch(r'[0-9a-f]{32}',ep) or (invocation is not None and invocation!=ep):
            return None
        invocation=ep
        if p.status=='blocked':return None
        raw=sum(transfer_bytes(row)); limit=p.limit_bytes()
        if reservation_bound and (getattr(p, 'remote_counter_epoch', None) != ep or getattr(p, 'bytes_offset', None) != raw):
            return None
        remaining=None if limit is None else int(limit)-int(p.used_bytes_total or 0)
        if p.id in shared_budgets:
            allocated = shared_budgets[p.id]
            if allocated is not None:
                remaining = allocated if remaining is None else min(remaining, allocated)
        if remaining is not None and remaining<=0:return None
        expiry=expiry_of(p)
        if not expiry and getattr(p,'start_on_first_use',False) and not getattr(p,'unlimited',False) and getattr(p,'time_limit_days',0):
            expiry=now+int(p.time_limit_days*86400)
        if p.id in expiry_limits:
            expiry = min(expiry, expiry_limits[p.id]) if expiry else expiry_limits[p.id]
        if expiry and expiry<=now:return None
        result.append({'public_key':key,'raw_total':raw,'remaining_bytes':remaining,'expires_at':int(expiry) if expiry else None})
    grant = {'action':'outage_grant','iface':name,'epoch':invocation,'peers':result}
    if shared_budgets:
        grant['shared_budget'] = True
        if reservation_bound:
            grant['reservation_bound'] = True
    return grant


def shared_enabled():
    return os.getenv('WG_PANEL_AWG_OUTAGE_SHARED_SUBSCRIPTIONS', '').lower() in ('1','true','yes')


def subscription_allocation(sub, iface_id, rows, forbidden):
    """Only allocate a subscription entirely on one guarded interface.

    All members must be live and sampled under the same coordinated sweep.
    An equal partition never grants the full shared budget to each member.
    """
    members = [getattr(link, 'peer', None) for link in sub.links]
    if (not sub.enabled or not members or any(p is None or p.iface_id != iface_id
            or p.id in forbidden or p.public_key not in rows or p.status == 'blocked' for p in members)
            or len({p.id for p in members}) != len(members)):
        return None
    limit = sub.limit_bytes()
    if limit is None:
        return {p.id: None for p in members}
    used = sum(int(p.used_bytes_total or 0) for p in members)
    remaining = int(limit) - used
    if remaining < len(members):
        return None
    each, extra = divmod(remaining, len(members))
    return {p.id: each + (i < extra) for i,p in enumerate(sorted(members, key=lambda p:p.id))}


def publish(node_post, node, grant):
    result=node_post(node,PATH,grant,timeout=6)
    if not isinstance(result,dict) or result.get('ok') is not True or result.get('iface')!=grant['iface']:
        raise RuntimeError('Node did not confirm outage grant.')
