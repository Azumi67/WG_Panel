import os
from panel_core.awg_accounting import MAX_BYTES, validate_epoch


def enabled():
    return os.getenv('WG_PANEL_AWG_SHARED_RESERVATIONS', '').lower() in ('1', 'true', 'yes')


def integer(value):
    if type(value) is not int or not 0 <= value <= MAX_BYTES:
        raise ValueError('Invalid quota reservation counter.')
    return value


def partition(previous, members, remaining, scope):
    remaining = integer(remaining)
    ordered = sorted(members, key=lambda x: x['id'])
    if not ordered or len({m['id'] for m in ordered}) != len(ordered) or len({(m['iface'], m['key']) for m in ordered}) != len(ordered):
        raise ValueError('Invalid reservation membership.')
    identities = [[m['id'], m['iface'], m['key'], validate_epoch(m['epoch'])] for m in ordered]
    if any(not i[3] for i in identities):
        raise ValueError('Reservation requires runtime epochs.')
    used = [integer(m['used']) for m in ordered]
    if previous is None:
        each, extra = divmod(remaining, len(ordered))
        caps = [integer(v + each + (i < extra)) for i, v in enumerate(used)]
        previous = dict(scope=scope, identities=identities, initial=used, caps=caps)
    if previous.get('scope') != scope or previous.get('identities') != identities:
        raise ValueError('Quota membership or terms changed; reservation review required.')
    initial, caps = previous['initial'], previous['caps']
    if not isinstance(initial, list) or not isinstance(caps, list):
        raise ValueError('Invalid stored reservation.')
    if len(initial) != len(used) or len(caps) != len(used):
        raise ValueError('Invalid stored reservation.')
    if any(v < integer(a) or integer(b) < a for v, a, b in zip(used, initial, caps)):
        raise ValueError('Quota reset requires reservation review.')
    budgets = {m['id']: max(0, integer(cap) - v) for m, cap, v in zip(ordered, caps, used)}
    if sum(budgets.values()) > remaining:
        raise ValueError('Outstanding reservations exceed remaining shared quota.')
    return previous, budgets


def allocate(context, peers, guarded, subscriptions, ownership, forbidden, now, *, existing_bound=()):
    from reseller_portal.models import Account, Setting
    from panel_core.node_counters import transfer_bytes
    mapping = {p.id: p for p in peers}
    rows = {p.id: guarded.get((p.iface.node_id, p.iface.name), {}).get(p.public_key)
            for p in peers if p.iface}
    budgets, expiries, rejected, covered = {}, {}, set(), set()

    def reserve(key, members, remaining, scope, expiry=None):
        ids = {p.id for p in members if p is not None}
        covered.update(ids)
        try:
            if len(ids) != len(members) or not ids or ids & forbidden:
                raise ValueError('Incomplete quota scope.')
            records = []
            for p in members:
                row = rows.get(p.id)
                if p.status == 'blocked' or not row or row.get('runtime_epoch') != p.remote_counter_epoch or sum(transfer_bytes(row)) != p.bytes_offset:
                    raise ValueError('Quota scope contains an unavailable or uncommitted peer.')
                records.append(dict(id=p.id, iface=p.iface_id, key=p.public_key, epoch=p.remote_counter_epoch, used=int(p.used_bytes_total or 0)))
            stored = context.db.session.get(Setting, key)
            if stored is None and any(p.iface_id in existing_bound for p in members):
                raise ValueError('Existing bound grant has no controller reservation; review required.')
            state, allocated = partition(stored.value if stored else None, records, remaining, scope)
            if stored is None:
                context.db.session.add(Setting(key=key, value=state))
            for pid, value in allocated.items():
                budgets[pid] = min(budgets.get(pid, value), value)
                if expiry:
                    expiries[pid] = min(expiries.get(pid, expiry), expiry)
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            rejected.update(ids)

    for sub in subscriptions.values():
        members = [getattr(link, 'peer', None) for link in sub.links]
        ids = {p.id for p in members if p is not None}
        if not sub.enabled or (context.to_ts(sub.expires_at) or now+1) <= now or any(p is None for p in members):
            rejected.update(ids)
            continue
        limit = sub.limit_bytes()
        if limit is None:
            covered.update(ids)
            if ids & forbidden:
                rejected.update(ids)
            expiry = context.to_ts(sub.expires_at)
            if expiry:
                for pid in ids:
                    expiries[pid] = min(expiries.get(pid, expiry), expiry)
            continue
        reserve('awg_reservation:sub:'+str(sub.id), members, max(0, int(limit)-sum(int(p.used_bytes_total or 0) for p in members)),
                ['subscription', sub.id, int(limit), context.to_ts(sub.expires_at)], context.to_ts(sub.expires_at))
    by_account = {}
    for row in ownership:
        by_account.setdefault(row.account_id, []).append(row)
    for account_id, links in by_account.items():
        members = [mapping.get(row.peer_id) for row in links]
        ids = {p.id for p in members if p is not None}
        account = context.db.session.get(Account, account_id)
        expiry = context.to_ts(account.expires_at) if account else None
        if not account or account.state != 'active' or not expiry or expiry <= now or any(p is None for p in members) or any(row.blocked for row in links):
            rejected.update(ids)
            continue
        limit = int(account.spec['traffic_gib'])*1024**3
        pending = sum(int(p.used_bytes_total or 0)-int(row.observed_bytes or 0) if int(p.used_bytes_total or 0)>=int(row.observed_bytes or 0) else int(p.used_bytes_total or 0) for p,row in zip(members,links))
        reserve('awg_reservation:account:'+str(account_id), members, max(0, limit-int(account.used_bytes or 0)-pending),
                ['account', account_id, account.generation, limit, expiry], expiry)
    return {pid: budgets.get(pid) for pid in covered-rejected}, expiries, rejected
