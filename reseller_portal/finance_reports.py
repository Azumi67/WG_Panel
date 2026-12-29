from collections import defaultdict
from datetime import datetime, timedelta
from sqlalchemy import func, literal
from models import db
from .models import Order, CommerceRequest, WalletEntry, WalletHold, FinanceExpense, Plan, Account
from . import service as s, wallet as w


EXPENSE_CATEGORIES={'hosting':'Server hosting','network':'Network and traffic','software':'Software and services','operations':'Operating costs','other':'Other'}


def finance_available():
    from flask import g
    if hasattr(g,'_finance_available'):
        return g._finance_available
    enabled=False
    active_reseller=Account.query.filter_by(state='active').first() is not None
    selling=bool(s.setting('bot_enabled',False)) or active_reseller
    for plan in Plan.catalog().filter_by(active=True).yield_per(100):
        try:
            if selling and w.plan_units(plan.spec.get('price'))>0:
                enabled=True
                break
        except (ValueError,TypeError,AttributeError):
            continue
    if not enabled and active_reseller:
        from .commerce import config, offers
        cfg=config()
        try:enabled=bool(cfg.get('enabled') and any(int(offer.get('price',0))>0 for offer in offers(cfg).values()))
        except (ValueError,TypeError,AttributeError):enabled=False
    g._finance_available=enabled
    return enabled


def expense_values(form):
    try:
        incurred=datetime.strptime(form.get('date',''),'%Y-%m-%d')
    except (TypeError,ValueError):
        raise ValueError('Enter a valid expense date.') from None
    if incurred.date()>datetime.utcnow().date() or incurred.year<2000:
        raise ValueError('Expense date must be between 2000 and today.')
    category=form.get('category','')
    if category not in EXPENSE_CATEGORIES:
        raise ValueError('Choose an expense category.')
    note=(form.get('note') or '').strip()
    if not 3<=len(note)<=300 or not note.isprintable():
        raise ValueError('Enter a single-line expense description of 3–300 characters.')
    quantity = str(form.get('quantity', '1')).strip()
    if not quantity.isascii() or not quantity.isdecimal() or len(quantity)>6 or int(quantity)<1:
        raise ValueError('Enter a quantity from 1 to 999999.')
    unit_price = w.units(form.get('amount'))
    amount = unit_price * int(quantity)
    if amount > w.MAX_UNITS:
        raise ValueError('The total expense exceeds the supported amount.')
    if int(quantity) > 1:
        note = f'{note} ({int(quantity)} × {w.display(unit_price)})'
        if len(note)>300:
            raise ValueError('Shorten the expense description to allow for the quantity.')
    return dict(currency=w.currency(form.get('currency')),amount=amount,incurred_at=incurred,category=category,note=note)

def report(account=None, days=30):
    days = days if days in (30, 90, 180) else 30
    since = datetime.utcnow().replace(hour=0,minute=0,second=0,microsecond=0) - timedelta(days=days-1)
    orders = s.buyer_orders(account=account) if account else Order.query
    requests = CommerceRequest.query
    ledger = WalletEntry.query
    holds = WalletHold.query
    if account:
        requests = requests.filter_by(account_id=account.id)
        ledger = ledger.filter_by(account_id=account.id)
        holds = holds.filter_by(account_id=account.id)
    money = defaultdict(lambda: dict(plans=0, addons=0, deposits=0, adjustments=0, reversals=0, posted=0, reserved=0, available=0, pending_deposits=0, pending_addons=0, expenses=0, expense_count=0))
    months = defaultdict(lambda: dict(plans=0, addons=0))
    unknown = 0
    approved = orders.filter(Order.state == 'approved', Order.reviewed_at >= since)
    for order in approved.yield_per(250):
        try:
            code = w.currency(order.spec.get('currency'))
            amount = w.plan_units(order.spec.get('price'))
        except (ValueError, TypeError, AttributeError):
            unknown += 1
            continue
        money[code]['plans'] += amount
        months[(code, order.reviewed_at.strftime('%Y-%m'))]['plans'] += amount
    for order in orders.filter_by(state='pending').yield_per(250):
        try:
            code=w.currency(order.spec.get('currency'))
            amount=w.plan_units(order.spec.get('price'))
        except (ValueError,TypeError,AttributeError):
            continue
        money[code]['pending_plans']=money[code].get('pending_plans',0)+amount
    for code, kind, amount in requests.filter(CommerceRequest.state == 'approved', CommerceRequest.reviewed_at >= since).with_entities(CommerceRequest.currency, CommerceRequest.kind, func.sum(CommerceRequest.amount)).group_by(CommerceRequest.currency, CommerceRequest.kind):
        money[code]['addons' if kind == 'addon' else 'deposits'] += int(amount)
    for code, kind, amount in ledger.filter(WalletEntry.created_at >= since, WalletEntry.kind.in_(['credit','debit','reversal'])).with_entities(WalletEntry.currency, WalletEntry.kind, func.sum(WalletEntry.amount)).group_by(WalletEntry.currency, WalletEntry.kind):
        money[code]['reversals' if kind == 'reversal' else 'adjustments'] += int(amount)
    posted = ledger.with_entities(WalletEntry.currency.label('currency'), func.sum(WalletEntry.amount).label('amount'), literal('posted').label('kind')).group_by(WalletEntry.currency)
    reserved = holds.filter_by(state='reserved').with_entities(WalletHold.currency.label('currency'), func.sum(WalletHold.amount).label('amount'), literal('reserved').label('kind')).group_by(WalletHold.currency)
    pending = requests.filter_by(state='pending').with_entities(CommerceRequest.currency.label('currency'), func.sum(CommerceRequest.amount).label('amount'), CommerceRequest.kind.label('kind')).group_by(CommerceRequest.currency, CommerceRequest.kind)
    snapshot = posted.union_all(reserved, pending).subquery()
    for code, amount, kind in db.session.query(snapshot.c.currency, snapshot.c.amount, snapshot.c.kind):
        key = {'deposit':'pending_deposits','addon':'pending_addons'}.get(kind,kind)
        money[code][key] += int(amount)
    for values in money.values():
        values['reserved'] += values['pending_addons']
        values['available'] = values['posted'] - values['reserved']
    for code, month, amount in requests.filter(CommerceRequest.state == 'approved', CommerceRequest.kind == 'addon', CommerceRequest.reviewed_at >= since).with_entities(CommerceRequest.currency, CommerceRequest.reviewed_at, CommerceRequest.amount).yield_per(250):
        months[(code, month.strftime('%Y-%m'))]['addons'] += int(amount)
    if account is None:
        expense_query=FinanceExpense.query.filter(FinanceExpense.voided_at.is_(None),FinanceExpense.incurred_at>=since,FinanceExpense.incurred_at<=datetime.utcnow())
        for code, date, amount in expense_query.with_entities(
                FinanceExpense.currency, FinanceExpense.incurred_at, FinanceExpense.amount).yield_per(250):
            money[code]['expenses'] += int(amount)
            money[code]['expense_count'] += 1
            bucket = months[code, date.strftime('%Y-%m')]
            bucket['expenses'] = bucket.get('expenses', 0) + int(amount)
    currency_rows = []
    calendar = []
    cursor = since.replace(day=1)
    current = datetime.utcnow().strftime('%Y-%m')
    while cursor.strftime('%Y-%m') <= current:
        calendar.append(cursor.strftime('%Y-%m'))
        cursor = (cursor.replace(day=28) + timedelta(days=4)).replace(day=1)
    for code, values in sorted(money.items()):
        if account is None and not any(values[k] for k in ('plans','addons','expenses','expense_count','pending_addons')) and not values.get('pending_plans'):
            continue
        rows = [(month, months.get((code, month), dict(plans=0, addons=0))) for month in calendar]
        peak = max((max(v['plans']+v['addons'], v.get('expenses', 0)) for _,v in rows), default=1) or 1
        currency_rows.append(dict(currency=code, **{k:w.display(v) for k,v in values.items() if k!='expense_count'}, expense_count=values['expense_count'], gross=w.display(values['plans']+values['addons']), balance_valid=values['available']>=0, expense_estimate=w.display(values['plans']+values['addons']-values['expenses']) if account is None else None, months=[dict(
            month=m, expenses=w.display(v.get('expenses', 0)),
            expense_percent=round(100*v.get('expenses', 0)/peak, 2),
            profit=w.display(v['plans']+v['addons']-v.get('expenses', 0)) if account is None else None,
            amount=w.display(v['plans']+v['addons']), plans=w.display(v['plans']), addons=w.display(v['addons']), percent=round(100*(v['plans']+v['addons'])/peak,2), plan_percent=round(100*v['plans']/peak,2), addon_percent=round(100*v['addons']/peak,2)) for m,v in rows]))
    return dict(days=days, start_date=since.date().isoformat(), end_date=datetime.utcnow().date().isoformat(), approved=approved.count(), pending=orders.filter_by(state='pending').count(), rejected=orders.filter(Order.state=='rejected', Order.reviewed_at>=since).count(), pending_requests=requests.filter_by(state='pending',kind='addon').count() if account is None else requests.filter_by(state='pending').count(), unknown=unknown, currencies=currency_rows)



def register(bp, admin, member):
    from flask import render_template, request, redirect, url_for, abort, Response, flash, session
    from flask_login import current_user
    import secrets, time, re
    from sqlalchemy.exc import IntegrityError
    from panel_core.controller_credentials import recent_login
    from panel_core.auth_security import ADMIN_SESSION_SECONDS
    @bp.get('/resellers/finance')
    @admin
    def admin_finance():
        if not finance_available():abort(404)
        from .models import Account
        days = request.args.get('days',30,type=int)
        selected = request.args.get('account', '')
        account = None
        if selected:
            if not selected.isascii() or not selected.isdecimal() or len(selected)>10: abort(400)
            account = db.session.get(Account,int(selected))
            if account is None: abort(404)
        data = report(account=account,days=days)
        if request.args.get('export') == 'csv':
            import csv, io
            out=io.StringIO()
            writer=csv.writer(out)
            writer.writerow(['period_days','reseller_id','currency','recorded_sales','plan_sales','resource_sales','pending_plan_payments','pending_resource_purchases','recorded_expenses','estimated_profit'])
            for c in data['currencies']:
                writer.writerow([data['days'],account.id if account else 'all',c['currency'],c['gross'],c['plans'],c['addons'],c.get('pending_plans','0'),c['pending_addons'],c['expenses'] if account is None else '',c['expense_estimate'] if c['expense_estimate'] is not None else ''])
            return Response(out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=wg-finance.csv','Cache-Control':'no-store'})
        accounts=Account.query.order_by(Account.username,Account.id).with_entities(Account.id,Account.username).all()
        expenses=[] if account is not None else FinanceExpense.query.order_by(FinanceExpense.incurred_at.desc(),FinanceExpense.id.desc()).limit(50).all()
        return render_template('reseller/finance_report.html', report=data, tenant=False, finance_accounts=accounts, finance_account=account, expenses=expenses, expense_nonce=secrets.token_hex(16), expense_today=datetime.utcnow().date().isoformat(), expense_categories=EXPENSE_CATEGORIES, expense_display=w.display),200,{'Cache-Control':'private, no-store'}
    @bp.post('/resellers/finance/expenses')
    @admin
    def finance_expenses():
        if not finance_available():abort(404)
        if not recent_login(session.get('admin_until'),time.time(),session_seconds=ADMIN_SESSION_SECONDS):
            abort(403,description='Sign in again before changing expense records.')
        period = request.form.get('days',30,type=int)
        period = period if period in (30,90,180) else 30
        actor=str(current_user.username)[:80]
        action=request.form.get('action')
        if action=='add':
            nonce=request.form.get('nonce','')
            if not re.fullmatch(r'[0-9a-f]{32}',nonce):abort(400)
            try:
                values=expense_values(request.form)
            except ValueError as exc:
                flash(str(exc),'error')
                return redirect(url_for('reseller.admin_finance',days=period,_anchor='finance-expenses'),code=303)
            previous=FinanceExpense.query.filter_by(operation_key=nonce).first()
            if previous is not None:
                if any(getattr(previous,k)!=v for k,v in values.items()):abort(409)
            else:
                db.session.add(FinanceExpense(operation_key=nonce,created_by=actor,**values))
                s.audit(actor,'finance_expense_recorded',nonce)
                try:db.session.commit()
                except IntegrityError:
                    db.session.rollback()
                    previous=FinanceExpense.query.filter_by(operation_key=nonce).first()
                    if previous is None or any(getattr(previous,k)!=v for k,v in values.items()):abort(409)
            flash('Expense recorded.','success')
        elif action=='void':
            row=FinanceExpense.query.filter_by(id=request.form.get('id',type=int)).with_for_update().first_or_404()
            if row.voided_at is None:
                row.voided_at=datetime.utcnow()
                s.audit(actor,'finance_expense_voided',str(row.id))
                db.session.commit()
            flash('Expense removed from totals; record retained.','success')
        else:abort(400)
        return redirect(url_for('reseller.admin_finance',days=period,_anchor='finance-expenses'),code=303)
    @bp.get('/r/finance')
    @member()
    def member_finance():
        return redirect(url_for('reseller.member_wallet'), code=302)
