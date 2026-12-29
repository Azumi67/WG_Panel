"""Opt-in bounded inventory reads. Unpaged callers keep the original contract.

Callers must apply authorization and visibility predicates before page_query.
Search is deliberately limited to persisted, non-secret fields; derived live
status and geography are not SQL search predicates.
"""
from dataclasses import dataclass
from sqlalchemy import exists, or_, select


@dataclass(frozen=True)
class PageRequest:
    page: int
    size: int
    search: str


def parse_page(args):
    if not any(k in args for k in ('page', 'page_size')):
        return None
    def number(key, default, maximum):
        raw = str(args.get(key, default))
        if not raw.isascii() or not raw.isdecimal() or len(raw) > 7:
            raise ValueError('Invalid ' + key)
        value = int(raw)
        if not 1 <= value <= maximum:
            raise ValueError('Invalid ' + key)
        return value
    search = str(args.get('q', '')).strip()
    if len(search) > 128 or '\x00' in search:
        raise ValueError('Invalid q')
    return PageRequest(number('page', 1, 1000000), number('page_size', 25, 100), search)


def literal_like(value):
    return '%' + value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


def page_query(query, options, *, columns, order):
    if options.search:
        pattern = literal_like(options.search)
        query = query.filter(or_(*(column.ilike(pattern, escape='\\') for column in columns)))
    query = query.order_by(None)
    total = query.enable_eagerloads(False).count()
    pages = (total + options.size - 1) // options.size
    # Do not silently return another page for an out-of-range request.
    rows = (query.order_by(*order).offset((options.page - 1) * options.size)
            .limit(options.size).all()) if options.page <= pages else []
    return rows, {'page': options.page, 'page_size': options.size, 'total': total,
                  'total_pages': pages, 'has_next': options.page < pages}


def owner_visibility(query, resource_id, ownership, account, ownership_id, mode):
    """Match the existing admin annotation: nondeleted ownership with an existing account."""
    if mode == 'all':
        return query
    owned = exists(select(1).select_from(ownership).join(account, account.id == ownership.account_id)
                   .where(ownership_id == resource_id, ownership.deleted.is_(False)))
    return query.filter(owned if mode == 'resellers' else ~owned)


def authorized_subscription_query(query, subscription, link, ownership, account_id):
    """Match authorized_subscriptions: reject mixed ownership and orphaned links."""
    active = ownership.deleted.is_(False)
    member = exists(select(1).where(ownership.subscription_id == subscription.id,
                                     ownership.account_id == account_id, active))
    foreign = exists(select(1).where(ownership.subscription_id == subscription.id,
                                      ownership.account_id != account_id, active))
    link_owner = exists(select(1).where(ownership.subscription_id == subscription.id,
                                         ownership.peer_id == link.peer_id,
                                         ownership.account_id == account_id, active)
                        .correlate(subscription, link))
    orphan = exists(select(1).select_from(link).where(link.subscription_id == subscription.id,
                                                      ~link_owner).correlate(subscription))
    return query.filter(member, ~foreign, ~orphan)


def admin_inventory_query(query, resource_id, family):
    """Apply precisely the visibility mode used by the existing after-request hook.

    Controller API clients retain their existing global inventory semantics.
    This is not a replacement for endpoint authentication or team permissions.
    """
    from flask import g
    from flask_login import current_user
    from reseller_portal.models import Ownership, Account
    from reseller_portal.presentation import resource_mode
    from reseller_portal.service import setting
    admin = current_user.is_authenticated and (getattr(current_user, 'is_admin', False)
                                               or getattr(current_user, 'is_superuser', False))
    team = getattr(g, 'team_account', None)
    if not admin and not team:
        return query
    mode = 'admin' if getattr(g,'telegram_team_actor',False) else resource_mode(setting('admin_resource_visibility:' + str('1' if team else current_user.id), True))
    g._inventory_page_visibility = mode
    query=owner_visibility(query, resource_id, Ownership, Account,
                            Ownership.peer_id if family == 'peers' else Ownership.subscription_id, mode)
    if getattr(g,'telegram_team_actor',False) and family=='subscriptions':
        from models import SubscriptionPeer
        # A subscription with a reseller-owned configuration is outside the team bot.
        foreign=exists(select(1).select_from(SubscriptionPeer).join(Ownership,Ownership.peer_id==SubscriptionPeer.peer_id)
                       .where(SubscriptionPeer.subscription_id==resource_id,Ownership.deleted.is_(False)))
        query=query.filter(~foreign)
    return query
