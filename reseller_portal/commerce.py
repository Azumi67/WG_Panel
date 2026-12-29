"""Shared wallet requests for authenticated web and shop bot callers.
Call mutations inside settings_transaction with a fresh account row lock.
Add-on approval also requires the existing account operation lock.
"""
import re
from models import db
from .models import CommerceReceipt, Account, CommerceRequest, Wallet, WalletEntry, WalletRenewal, Order, Plan, PaymentVerification
from . import service as s, wallet as w

CURRENCIES = ('TOMAN','IRR','USD','EUR','TRX','USDT_TRC20')
PRODUCTS = {'traffic_gib': ('Extra traffic', 'GiB', 10000000), 'peers': ('Peer slots', 'slots', 100000), 'subscriptions': ('Subscription slots','slots',100000)}


def config():
    return s.setting('commerce_config', {}) or {}


def payment_instructions(spec):
    cfg = config()
    if cfg.get('shared_payment') and cfg.get('currency') == spec.get('currency') and cfg.get('instructions'):
        return cfg['instructions']
    return spec.get('payment_instructions')


def offers(cfg=None):
    cfg = config() if cfg is None else cfg
    
    result = {k: dict(id=k, product=k, name=PRODUCTS[k][0], quantity=1, price=int(v), custom=True)
              for k,v in cfg.get('prices',{}).items() if k in PRODUCTS}
    for key, value in cfg.get('packs',{}).items():
        if value.get('published'):
            result[key] = dict(value, id=key, custom=False)
    return result


def save_pack(form):
    import secrets
    cfg = config(); currency_code(cfg.get('currency')); packs = dict(cfg.get('packs',{}))
    key = str(form.get('pack_id') or '')
    if key and key not in packs:
        raise ValueError('Unknown product.')
    if form.get('remove') == 'yes':
        packs.pop(key, None)
    else:
        product = str(form.get('product') or '')
        name = str(form.get('name') or '').strip()
        quantity = str(form.get('quantity') or '')
        if product not in PRODUCTS or not 1 <= len(name) <= 80 or not name.isprintable() or not re.fullmatch(r'[1-9][0-9]{0,6}',quantity) or int(quantity)>PRODUCTS[product][2]:
            raise ValueError('Enter a product name and valid whole quantity.')
        if not key and len(packs) >= 50: raise ValueError('Catalog limit reached.')
        packs[key or ('p'+secrets.token_hex(6))] = dict(name=name,product=product,quantity=int(quantity),price=w.units(form.get('price')),published=form.get('published')=='yes')
    s.put('commerce_config', dict(cfg,packs=packs))


def locked_account(aid):
    a = db.session.get(Account, aid, with_for_update=True, populate_existing=True)
    if not a or a.state != 'active':
        raise ValueError('Account unavailable.')
    return a


def currency_code(value):
    code = w.currency(value)
    if code not in CURRENCIES:
        raise ValueError('Choose a supported currency.')
    return code


def save_unit_prices(form):
    cfg = config()
    if form.get('currency') != cfg.get('currency'):
        raise ValueError('Currency changed. Reload the catalog.')
    currency_code(cfg.get('currency'))
    prices = {key: w.units(str(form.get(key) or '').strip()) for key in PRODUCTS
              if str(form.get(key) or '').strip()}
    s.put('commerce_config', dict(cfg, prices=prices))


def save_one_unit_price(form):
    """Update only the selected offer; other offers and payment settings survive."""
    cfg = config()
    if form.get('currency') != cfg.get('currency'):
        raise ValueError('Currency changed. Reload the catalog.')
    currency_code(cfg.get('currency'))
    key = form.get('product')
    if key not in PRODUCTS:
        raise ValueError('Unknown resource.')
    prices = dict(cfg.get('prices', {}))
    
    if str(prices.get(key, '')) != str(form.get('original_price', '')):
        raise ValueError('This price changed. Reload the catalog.')
    if form.get('published') == 'yes':
        prices[key] = w.units(str(form.get('price') or '').strip())
    else:
        prices.pop(key, None)
    s.put('commerce_config', dict(cfg, prices=prices))


def save_config(form, *, preserve_prices=False):
    code = currency_code(form.get('currency'))
    instructions = str(form.get('instructions') or '').strip()
    bank = {k:str(form.get(k) or '').strip() for k in ('bank_name','bank_holder','bank_destination')}
    if any(len(v)>160 or (v and not v.isprintable()) for v in bank.values()):
        raise ValueError('Bank details must be single lines of up to 160 characters.')
    if any(bank.values()) and not all(bank.values()):
        raise ValueError('Complete the bank name, account holder and destination together.')
    extra = instructions
    if all(bank.values()):
        instructions = '\n'.join([f'Bank: {bank["bank_name"]}',f'Account holder: {bank["bank_holder"]}',f'Payment destination: {bank["bank_destination"]}',extra]).strip()
    enabled = form.get('enabled') == 'yes'
    if len(instructions) > 1500 or (enabled and not instructions):
        raise ValueError('Enter payment instructions (maximum 1500 characters).')
    prices = {}
    for key in PRODUCTS:
        raw = str(form.get(key) or '').strip()
        if raw:
            prices[key] = w.units(raw)
    old = config()
    if preserve_prices:
        prices = dict(old.get("prices", {}))
    if old.get('currency') and old['currency'] != code and (old.get('packs') or old.get('prices')):
        raise ValueError('Remove the existing resource prices and packs before changing currency.')
    s.put('commerce_config', dict(old,enabled=enabled,currency=code,instructions=instructions,prices=prices,
        shared_payment=form.get('shared_payment')=='yes',auto_spend=form.get('auto_spend')=='yes',bank=bank,extra_instructions=extra))


def nonce_key(aid, kind, nonce):
    if not re.fullmatch(r'[0-9a-f]{16,48}', str(nonce or '')):
        raise ValueError('Reload the form before submitting.')
    return f'commerce:{aid}:{kind}:{nonce}'


def lock_reference(reference):
    fingerprint = s.digest(reference.strip().lower())
    if db.session.get_bind().dialect.name == 'postgresql':
        from sqlalchemy import text
        key = int.from_bytes(bytes.fromhex(fingerprint)[:8], 'big', signed=True)
        db.session.execute(text('SELECT pg_advisory_xact_lock(:key)'), {'key':key})
    return fingerprint


def check_external_reference(reference, *, request_id=None, order_id=None):
    fingerprint = lock_reference(reference)
    other = CommerceRequest.query.filter_by(reference_hash=fingerprint).first()
    if other and other.id != request_id:
        raise ValueError('This payment reference was already submitted.')
    proof = CommerceReceipt.query.filter_by(fingerprint=fingerprint).first()
    if proof and proof.request_id != request_id:
        raise ValueError('This receipt was already submitted for a wallet deposit.')
    order = Order.query.filter_by(reference_hash=fingerprint).first()
    if order and order.id != order_id:
        raise ValueError('This payment reference was already submitted for a plan.')
    from sqlalchemy import func
    verification = PaymentVerification.query.filter(func.lower(PaymentVerification.external_reference)==reference.lower()).first()
    if verification and verification.order_id != order_id:
        raise ValueError('This settlement reference was already verified.')
    return fingerprint


def deposit(a, amount, reference, nonce, *, expected_currency=None, evidence=None):
    cfg = config()
    if not cfg.get('enabled'):
        raise ValueError('Wallet recharge is not enabled.')
    code = currency_code(cfg.get('currency'))
    if expected_currency != code:
        raise ValueError('Currency changed. Review payment instructions again.')
    amount = w.units(amount)
    reference = str(reference or '').strip()
    if not 5 <= len(reference) <= 160 or not reference.isprintable() or reference.lower().startswith(('wallet:', 'photo:', 'upload:')) or reference.casefold() in ('paid','done','payment sent','واریز شد','پرداخت شد'):
        raise ValueError('Enter a genuine transaction reference (5–160 characters).')
    key = nonce_key(a.id,'deposit',nonce)
    old = CommerceRequest.query.filter_by(operation_key=key).first()
    if old:
        if (old.amount,old.currency,old.reference)!=(amount,code,reference) or (evidence and not CommerceReceipt.query.filter_by(request_id=old.id,fingerprint=s.digest(evidence['proof'].lower())).first()):
            raise ValueError('Request already submitted with different details.')
        return old
    wallet = db.session.get(Wallet,a.id)
    if wallet and wallet.currency != code:
        raise ValueError('Wallet currency does not match the recharge configuration.')
    if CommerceRequest.query.filter_by(account_id=a.id,kind='deposit',state='pending').count() >= 5:
        raise ValueError('Too many pending recharges. Wait for review.')
    fingerprint = check_external_reference(reference)
    if evidence:
        
        proof_hash = check_external_reference(evidence['proof'])
        if CommerceReceipt.query.filter_by(fingerprint=proof_hash).first():
            raise ValueError('This receipt was already submitted.')
    row = CommerceRequest(account_id=a.id,kind='deposit',amount=amount,currency=code,reference=reference,reference_hash=fingerprint,operation_key=key,spec={'payment_instructions':cfg.get('instructions','')} if evidence else {})
    db.session.add(row); db.session.flush()
    if evidence:
        db.session.add(CommerceReceipt(request_id=row.id,fingerprint=proof_hash,source=evidence['source'],
            image_enc=evidence.get('image_enc'),mime=evidence.get('mime'),file_enc=evidence.get('file_enc')))
        db.session.flush()
    s.audit('reseller:'+str(a.id),'wallet_recharge_requested',f'request={row.id} amount={w.display(amount)} {code}')
    return row


def addon(a, product, quantity, nonce, *, expected_price, expected_currency):
    cfg = config()
    offer = offers(cfg).get(product)
    if not cfg.get('enabled') or not offer:
        raise ValueError('This add-on is unavailable.')
    offer_id = product
    product = offer['product']
    code = currency_code(cfg.get('currency'))
    price = int(offer['price'])
    if str(price)!=str(expected_price) or code!=expected_currency:
        raise ValueError('Price changed. Review the current offer.')
    if not re.fullmatch(r'[1-9][0-9]{0,6}',str(quantity or '')):
        raise ValueError('Enter a positive whole quantity.')
    quantity = int(quantity)
    if not offer['custom'] and quantity != offer['quantity']:
        raise ValueError('This package has a fixed quantity.')
    amount = quantity * price if offer['custom'] else price
    key = nonce_key(a.id,'addon-'+offer_id,nonce)
    old = CommerceRequest.query.filter_by(operation_key=key).first()
    if old:
        if (old.amount,old.currency,old.spec.get('product'),old.spec.get('quantity'))!=(amount,code,product,quantity):
            raise ValueError('Request already submitted with different details.')
        return old
    if a.expires_at <= s.now():
        raise ValueError('Renew the plan before adding resources.')
    wallet = db.session.get(Wallet,a.id)
    if not wallet or wallet.currency != code or not 0 < amount <= w.MAX_UNITS or w.totals(a.id)[2] < amount:
        raise ValueError('Insufficient available wallet balance or currency mismatch.')
    if CommerceRequest.query.filter_by(account_id=a.id,kind='addon',state='pending').count() >= 5:
        raise ValueError('Too many pending add-ons. Wait for review.')
    if int(a.spec[product])+quantity > PRODUCTS[product][2]:
        raise ValueError('Requested allowance exceeds supported limits.')
    row = CommerceRequest(account_id=a.id,kind='addon',amount=amount,currency=code,operation_key=key,spec={'product':product,'quantity':quantity,'generation':a.generation,'expires_at':a.expires_at.isoformat(),'offer':offer_id,'automatic':bool(cfg.get('auto_spend'))})
    db.session.add(row);db.session.flush()
    s.audit('reseller:'+str(a.id),'addon_reserved',f'request={row.id} product={product} quantity={quantity}')
    return row


def review(a,row,approve,actor,note=''):
    if row.account_id != a.id or row.state != 'pending':
        raise ValueError('Request already reviewed or unavailable.')
    if not approve:
        row.state='rejected'
    elif row.kind=='deposit':
        check_external_reference(row.reference,request_id=row.id)
        wallet=db.session.get(Wallet,a.id)
        if wallet is None:
            wallet=Wallet(account_id=a.id,currency=row.currency);db.session.add(wallet);db.session.flush()
        if wallet.currency!=row.currency or w.totals(a.id)[0]+row.amount>w.MAX_UNITS:
            raise ValueError('Wallet currency mismatch or balance limit exceeded.')
        db.session.add(WalletEntry(account_id=a.id,currency=row.currency,amount=row.amount,kind='deposit',reason=f'Approved recharge #{row.id}',actor=actor,operation_key=f'deposit:{row.id}'))
        row.state='approved'
    elif row.kind=='addon':
        product=row.spec['product']; quantity=int(row.spec['quantity'])
        if a.generation!=row.spec['generation'] or a.expires_at.isoformat()!=row.spec['expires_at'] or a.expires_at<=s.now():
            raise ValueError('Billing period changed. Reject this request to release funds.')
        if int(a.spec[product])+quantity>PRODUCTS[product][2]:
            raise ValueError('Allowance limit exceeded. Reject this request.')
        wallet=db.session.get(Wallet,a.id)
        if not wallet or wallet.currency!=row.currency:
            raise ValueError('Wallet currency mismatch.')
        w.totals(a.id) 
        a.spec={**a.spec,product:int(a.spec[product])+quantity}
        db.session.add(WalletEntry(account_id=a.id,currency=row.currency,amount=-row.amount,kind='addon_purchase',reason=f'Add-on #{row.id}: {PRODUCTS[product][0]} +{quantity}',actor=actor,operation_key=f'addon:{row.id}'))
        row.state='approved'
    else:
        raise ValueError('Unknown request type.')
    row.reviewed_at=s.now();row.reviewer=actor;row.note=str(note or '')[:300]
    s.audit(actor,'commerce_'+row.state,f'account={a.id} request={row.id} kind={row.kind}')
    lang=s.setting('bot_lang:'+a.telegram_id,'en') if a.telegram_id else 'en'
    label=('درخواست' if lang=='fa' else 'Request')
    status=({'approved':'تأیید شد','rejected':'رد شد'}[row.state] if lang=='fa' else row.state)
    s.notify(a,'commerce:'+str(row.id),f'{label} #{row.id}: {status}. {w.display(row.amount)} {row.currency}')
    db.session.flush()
    if db.session.get(Wallet,a.id): w.totals(a.id)


def schedule(a, plan, terms, recurring=False):
    from .billing import terms_key
    cfg=config()
    if not cfg.get('enabled') or not plan or not plan.active or terms!=terms_key(plan):
        raise ValueError('Plan is unavailable or its terms changed.')
    from .renewal_lifecycle import renewal_status
    eligibility=renewal_status(a,at=max(s.now(),a.expires_at))
    if not eligibility['allowed']:raise ValueError(eligibility['reason'])
    wallet=db.session.get(Wallet,a.id)
    if not wallet or wallet.currency!=w.currency(plan.spec.get('currency')):
        raise ValueError('A compatible wallet is required.')
    w.plan_units(plan.spec.get('price'))
    row=db.session.get(WalletRenewal,a.id)
    if row is None:
        row=WalletRenewal(account_id=a.id);db.session.add(row)
    row.plan_id=plan.id;row.terms=terms;row.due_at=a.expires_at;row.state='scheduled';row.order_id=None;row.note=''
    if recurring and not cfg.get('auto_spend'):
        raise ValueError('Automatic settlement is not enabled.')
    s.put('wallet_recurring:'+str(a.id), {'enabled':bool(recurring)})
    s.audit('reseller:'+str(a.id),'wallet_renewal_scheduled',f'plan={plan.id} due={row.due_at.isoformat()}')


def run_due(limit=10):
    """One scheduled renewal order per opt-in. Uses existing manual review path.
    No network sampling or plan activation inside this transaction.
    """
    from .database import settings_transaction
    from .billing import terms_key
    ids=[aid for aid, in db.session.query(WalletRenewal.account_id).filter(WalletRenewal.state=='scheduled',WalletRenewal.due_at<=s.now()).order_by(WalletRenewal.due_at).limit(limit).all()]
    db.session.rollback()
    for aid in ids:
        with settings_transaction(label='wallet:scheduled-renewal'):
            a=db.session.get(Account,aid,with_for_update=True,populate_existing=True)
            row=db.session.get(WalletRenewal,aid,with_for_update=True)
            if not row or row.state!='scheduled' or row.due_at>s.now():continue
            try:
                with db.session.begin_nested():
                    if not config().get('enabled') or not a or a.state!='active' or a.expires_at!=row.due_at:
                        raise ValueError('Account or billing date changed.')
                    plan=db.session.get(Plan,row.plan_id)
                    if not plan or not plan.active or terms_key(plan)!=row.terms:
                        raise ValueError('Plan terms changed. Schedule again.')
                    if s.buyer_orders(account=a).filter_by(state='pending').first():
                        raise ValueError('An open order already exists.')
                    order=s.order_new(a.telegram_id,plan.id,account=a,require_new=True)
                    w.reserve(a,order);row.state='submitted';row.order_id=order.id;row.note='Awaiting wallet settlement.' if config().get('auto_spend') else 'Awaiting administrator approval.'
            except ValueError as exc:
                row.state='failed';row.note=str(exc)[:300]
            if a and a.telegram_id:
                s.notify(a,'scheduled-renewal:'+row.due_at.isoformat(),f'Wallet renewal: {row.note}')


def release_period_addons(account, actor):
    
    
    rows=CommerceRequest.query.filter_by(account_id=account.id,kind='addon',state='pending').with_for_update().all()
    for row in rows:
        review(account,row,False,str(actor),'Billing period replaced by a plan renewal; funds released.')


def renewal_approved(account, order):
    row = db.session.get(WalletRenewal,account.id)
    if not row: return
    if row.order_id != order.id or row.state != 'submitted':
        if row.state=='scheduled':
            row.state='cancelled';row.note='Billing period changed by another purchase.'
            s.put('wallet_recurring:'+str(account.id),{'enabled':False})
        return
    row.state = 'completed'; row.note = 'Renewal activated.'
    if not s.setting('wallet_recurring:'+str(account.id),{}).get('enabled') or not config().get('auto_spend'):
        return
    from .billing import terms_key
    plan = db.session.get(Plan,row.plan_id)
    if plan and plan.active and terms_key(plan)==row.terms:
        row.due_at=account.expires_at; row.state='scheduled'; row.order_id=None; row.note='Next renewal scheduled.'
    else:
        row.note='Plan terms changed; schedule again.'


def settle_automatic(limit=1):
    """Only new explicitly marked purchases. Never auto-approve external receipts.
    Run outside a settings transaction using the same locks as manual review.
    """
    from .database import settings_transaction
    from .models import WalletHold
    if not config().get('auto_spend') or not config().get('enabled'):
        db.session.rollback();return
    ids=[(r.id,r.account_id) for r in CommerceRequest.query.join(Account,Account.id==CommerceRequest.account_id).filter(Account.state=='active',CommerceRequest.kind=='addon',CommerceRequest.state=='pending',CommerceRequest.spec['automatic'].as_boolean().is_(True)).order_by(CommerceRequest.id).limit(limit).all()]
    db.session.rollback()
    for rid,aid in ids:
        with s.account_operation(aid), settings_transaction(label='commerce:auto-addon'):
            if not config().get('auto_spend') or not config().get('enabled'):continue
            a=db.session.get(Account,aid,with_for_update=True,populate_existing=True)
            row=db.session.get(CommerceRequest,rid,with_for_update=True,populate_existing=True)
            if not row or row.state!='pending' or not row.spec.get('automatic'):continue
            if not a or a.state!='active':continue
            try:
                with db.session.begin_nested():review(a,row,True,'wallet:auto')
            except ValueError as exc:
                review(a,row,False,'wallet:auto',str(exc))
    order_ids=[oid for oid, in db.session.query(Order.id).join(WalletHold,WalletHold.order_id==Order.id).filter(Order.state=='pending',WalletHold.state=='reserved',Order.spec['_auto_wallet'].as_boolean().is_(True)).order_by(Order.id).limit(100).all()]
    db.session.rollback()
    from . import review_order
    from flask import current_app
    retries=s.settings_many('wallet_auto_retry:'+str(oid) for oid in order_ids)
    db.session.rollback()
    attempted=0
    for oid in order_ids:
        if attempted>=limit:break
        retry=retries.get('wallet_auto_retry:'+str(oid)) or {}
        if retry.get('until','') > s.now().isoformat():continue
        attempted+=1
        try:
            
            review_order(oid,'approve',{'verified':'yes'},'wallet:auto')
        except Exception:
            db.session.rollback()
            from datetime import timedelta
            with settings_transaction(label='commerce:auto-retry'):
                s.put('wallet_auto_retry:'+str(oid),{'until':(s.now()+timedelta(minutes=5)).isoformat()})
            current_app.logger.warning('Automatic wallet order %s remains pending; review or retry.',oid)
