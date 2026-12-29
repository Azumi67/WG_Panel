"""Optional, single-currency reseller wallet. All mutations require a settings
transaction and a locked Account row. Ledger entries are append-only in app code.
"""
import re
from decimal import Decimal, InvalidOperation
from sqlalchemy import func
from models import db
from .models import Wallet, WalletEntry, WalletHold, PaymentVerification, CommerceRequest

SCALE = 100_000_000
MAX_UNITS = 9_000_000_000_000_000_000
PREFIX = 'wallet:order:'


def units(value):
    raw = str(value or '').strip()
    if not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,8})?', raw):
        raise ValueError('Enter a positive amount with at most eight decimal places.')
    try:
        amount = Decimal(raw) * SCALE
    except InvalidOperation:
        raise ValueError('Invalid amount.') from None
    if not 0 < amount <= MAX_UNITS:
        raise ValueError('Amount is outside the supported range.')
    return int(amount)


def plan_units(value):
    try:
        parsed = Decimal(str(value))
    except InvalidOperation:
        raise ValueError('Invalid plan amount.') from None
    if not parsed.is_finite() or not 0 < parsed <= Decimal(MAX_UNITS) / SCALE or parsed.as_tuple().exponent < -8:
        raise ValueError('Plan price is outside the wallet range.')
    return units(format(parsed, 'f'))


def display(value):
    return format(Decimal(int(value)) / SCALE, 'f')


def currency(value):
    value = str(value or '').strip().upper()
    if not re.fullmatch(r'[A-Z][A-Z0-9_-]{1,15}', value):
        raise ValueError('Choose a valid currency code.')
    return value


def totals(aid):
    posted_q = db.session.query(func.coalesce(func.sum(WalletEntry.amount), 0)).filter(WalletEntry.account_id == aid).scalar_subquery()
    hold_q = db.session.query(func.coalesce(func.sum(WalletHold.amount), 0)).filter(WalletHold.account_id == aid, WalletHold.state == 'reserved').scalar_subquery()
    addon_q = db.session.query(func.coalesce(func.sum(CommerceRequest.amount), 0)).filter_by(account_id=aid, kind='addon', state='pending').scalar_subquery()
    posted, held, addons = map(int, db.session.query(posted_q, hold_q, addon_q).one())
    reserved = held + addons
    if not 0 <= reserved <= posted <= MAX_UNITS:
        raise ValueError('Wallet totals require administrator review.')
    return posted, reserved, posted - reserved


def view(aid):
    wallet = db.session.get(Wallet, aid)
    if wallet is None:
        return None
    posted, reserved, available = totals(aid)
    return dict(currency=wallet.currency, posted=display(posted), reserved=display(reserved),
                available=display(available), available_units=available, posted_units=posted)


def adjust(account, form, actor):
    from . import service as s
    if account.state == 'deleted':
        raise ValueError('Account is deleted.')
    code = currency(form.get('currency'))
    amount = units(form.get('amount'))
    direction = form.get('direction')
    if direction not in ('credit', 'debit'):
        raise ValueError('Choose credit or debit.')
    if direction == 'debit':
        amount = -amount
    reason = str(form.get('reason') or '').strip()
    if not 5 <= len(reason) <= 300 or not reason.isprintable():
        raise ValueError('Enter a single-line reason of 5–300 characters.')
    nonce = str(form.get('nonce') or '')
    if not re.fullmatch(r'[0-9a-f]{32}', nonce):
        raise ValueError('Reload the wallet form before submitting.')
    key = f'adjust:{account.id}:{nonce}'
    existing = WalletEntry.query.filter_by(operation_key=key).first()
    if existing:
        if (existing.amount, existing.currency, existing.reason) != (amount, code, reason):
            raise ValueError('This adjustment was already submitted with different details.')
        return existing
    wallet = db.session.get(Wallet, account.id)
    if wallet is None:
        if amount < 0:
            raise ValueError('Enable the wallet with a credit first.')
        wallet = Wallet(account_id=account.id, currency=code)
        db.session.add(wallet)
        db.session.flush()
    if wallet.currency != code:
        raise ValueError('Wallet currency cannot be changed or converted.')
    posted, reserved, available = totals(account.id)
    if available + amount < 0 or posted + amount > MAX_UNITS:
        raise ValueError('Insufficient available balance or wallet maximum exceeded.')
    entry = WalletEntry(account_id=account.id, currency=code, amount=amount,
                        kind=direction, reason=reason, actor=str(actor), operation_key=key)
    db.session.add(entry)
    s.audit(actor, 'wallet_' + direction, f'account={account.id} amount={display(amount)} {code} key={nonce}')
    return entry


def reverse_adjustment(account, entry_id, reason, actor):
    """Compensate a manual entry once, under the same account lock as adjust."""
    from . import service as s
    if account.state == 'deleted':
        raise ValueError('Account is deleted.')
    original = db.session.get(WalletEntry, entry_id)
    if (original is None or original.account_id != account.id or
            original.kind not in ('credit', 'debit') or
            not original.operation_key.startswith(f'adjust:{account.id}:')):
        raise ValueError('Only manual adjustments on this account can be reversed.')
    reason = str(reason or '').strip()
    if not 5 <= len(reason) <= 260 or not reason.isprintable():
        raise ValueError('Enter a single-line reversal reason of 5–260 characters.')
    key = f'reverse:{original.id}'
    note = f'Reversal of #{original.id}: {reason}'
    existing = WalletEntry.query.filter_by(operation_key=key).first()
    if existing:
        if existing.reason != note or existing.account_id != account.id:
            raise ValueError('This adjustment has already been reversed.')
        return existing
    wallet = db.session.get(Wallet, account.id)
    if wallet is None or wallet.currency != original.currency:
        raise ValueError('Wallet currency mismatch.')
    posted, reserved, available = totals(account.id)
    amount = -original.amount
    if available + amount < 0 or posted + amount > MAX_UNITS:
        raise ValueError('Cannot reverse: insufficient available balance or wallet maximum exceeded. Reserved funds are protected.')
    entry = WalletEntry(account_id=account.id, currency=original.currency, amount=amount,
                        kind='reversal', reason=note, actor=str(actor), operation_key=key)
    db.session.add(entry)
    s.audit(actor, 'wallet_reversal', f'account={account.id} original={original.id} amount={display(amount)} {original.currency}')
    return entry


def reserve(account, order):
    from . import service as s
    if order.account_id != account.id or order.state != 'pending':
        raise ValueError('This order is not available for wallet payment.')
    old = db.session.get(WalletHold, order.id)
    if old:
        if old.account_id == account.id and old.state == 'reserved' and order.payment_ref == PREFIX + str(order.id):
            return old
        raise ValueError('Wallet payment has already been processed.')
    if order.payment_ref:
        raise ValueError('This order already has a payment under review.')
    wallet = db.session.get(Wallet, account.id)
    code = currency(order.spec.get('currency'))
    amount = plan_units(order.spec.get('price'))
    if wallet is None or code != wallet.currency:
        raise ValueError('The wallet is unavailable or uses a different currency.')
    if totals(account.id)[2] < amount:
        raise ValueError('Insufficient available wallet balance.')
    hold = WalletHold(order_id=order.id, account_id=account.id, currency=code, amount=amount, state='reserved')
    db.session.add(hold)
    order.payment_ref = PREFIX + str(order.id)
    order.reference_hash = s.digest(order.payment_ref)
    from .commerce import config
    cfg=config()
    if cfg.get('enabled') and cfg.get('auto_spend'):
        order.spec={**order.spec,'_auto_wallet':True}
    s.audit('reseller:'+str(account.id), 'wallet_reserved', f'order={order.id} amount={display(amount)} {code}')
    return hold


def checked_hold(order, account):
    hold = db.session.get(WalletHold, order.id, with_for_update=True)
    if hold is None:
        if (order.payment_ref or '').lower().startswith(PREFIX):
            raise ValueError('Wallet reservation is missing. Do not approve this order.')
        return None
    if (account is None or order.account_id != account.id or hold.account_id != account.id
            or hold.state != 'reserved' or order.state != 'pending'
            or hold.currency != currency(order.spec.get('currency'))
            or hold.amount != plan_units(order.spec.get('price'))
            or order.payment_ref != PREFIX + str(order.id)):
        raise ValueError('Wallet reservation does not match this order.')
    return hold


def capture(order, account, actor):
    from . import service as s
    hold = checked_hold(order, account)
    if hold is None:
        return False
    totals(account.id)
    db.session.add(WalletEntry(account_id=account.id, currency=hold.currency,
        amount=-hold.amount, kind='plan_purchase', reason=f'Plan order #{order.id}',
        actor=str(actor), operation_key=f'capture:{order.id}'))
    hold.state = 'captured'
    hold.closed_at = s.now()
    db.session.add(PaymentVerification(order_id=order.id, reviewer=str(actor), method='wallet',
        external_reference=order.payment_ref, external_reference_hash=s.digest('wallet-settlement:'+str(order.id)),
        amount=str(order.spec['price']), currency=hold.currency))
    db.session.flush()
    s.audit(actor, 'wallet_captured', f'order={order.id} amount={display(hold.amount)} {hold.currency}')
    return True


def release(order, account, actor):
    from . import service as s
    hold = checked_hold(order, account)
    if hold is not None:
        hold.state = 'released'
        hold.closed_at = s.now()
        s.audit(actor, 'wallet_released', f'order={order.id}')


def assert_closable(account):
    if CommerceRequest.query.filter_by(account_id=account.id,state="pending").first():
        raise ValueError("Resolve pending wallet requests before removing this account.")
    if db.session.get(Wallet, account.id) and totals(account.id)[:2] != (0, 0):
        raise ValueError('Settle the wallet balance and pending reservations before removing this account.')
