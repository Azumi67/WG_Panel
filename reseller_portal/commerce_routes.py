import secrets
import hashlib
import re
from flask import abort, flash, g, redirect, render_template, request, url_for, jsonify
from flask_login import current_user
from models import db
from sqlalchemy import literal, union_all
from .commerce_directory import payment_index, paginate_index, automatic_order, automatic_request
from . import commerce as c, wallet as w, service as s
from .database import settings_transaction
from .models import Account, CommerceRequest, WalletEntry, WalletRenewal, Plan, Order, WalletHold, PaymentVerification, CommerceReceipt, Wallet, HiddenOrder
from .billing import _current_account, terms_key, uploaded_image, valid_payment, checkout_balance


def register(bp, admin, member):
    @bp.route('/resellers/commerce',methods=['GET','POST'])
    @admin
    def admin_commerce():
        if request.method=='POST':
            inline=request.headers.get('X-Payment-Settings-Dialog')=='1'
            if inline and request.form.get('operation') in ('pack','units','unit'):
                return jsonify(ok=False,error='Invalid payment settings operation.'),400
            try:
                with settings_transaction(label='commerce:configuration'):
                    from .database import lock_application_key
                    lock_application_key("commerce_config")
                    if request.form.get("operation") == "pack": c.save_pack(request.form)
                    elif request.form.get("operation") == "units": c.save_unit_prices(request.form)
                    elif request.form.get("operation") == "unit": c.save_one_unit_price(request.form)
                    else: c.save_config(request.form, preserve_prices=True)
                    s.audit(current_user.username,'commerce_settings_updated','Wallet configuration and add-on prices updated.')
            except ValueError as exc:
                if inline:return jsonify(ok=False,error=str(exc)),400
                raise
            if inline:
                return jsonify(ok=True,currency=c.config().get('currency')),200,{'Cache-Control':'no-store'}
            flash('Commerce settings saved.','success')
            return redirect(url_for('reseller.admin_commerce',view='addons' if request.form.get('operation') in ('pack','units','unit') else 'payments'),code=303)
        view=request.args.get('view','payments')
        if view=='settings':
            return redirect(url_for('reseller.admin_commerce',settings='1'))
        if view not in ('payments','wallets','addons','settings'):view='payments'
        state=request.args.get('state','pending')
        if state not in ('pending','approved','rejected','cancelled','history','all'):state='pending'
        queue=request.args.get('queue','manual')
        if queue not in ('manual','automatic','all'):queue='manual'
        focus_match=re.fullmatch(r'(order|request):([1-9][0-9]{0,9})',request.args.get('focus',''))
        focus=(focus_match[1],int(focus_match[2])) if focus_match and int(focus_match[2])<=2147483647 else None
        if focus:state='all';queue='all'
        kind=request.args.get('kind','all')
        if kind not in ('all','plans','deposits','resources'):kind='all'
        q=request.args.get('q','').strip()[:100]
        if focus:kind='all';q=''
        cfg=c.config(); auto_enabled=bool(cfg.get('enabled') and cfg.get('auto_spend'))
        index=None; payment_rows=[]; photos={}; order_ids=[]; payment_verifications={}; receipts=set()
        if view=='payments':
            index=payment_index(state,kind,q,1 if focus else max(1,request.args.get('page',1,type=int)),queue=queue,focus=focus,auto_enabled=auto_enabled)
            order_ids=[row.id for row in index.items if row.source=='order']
            request_ids=[row.id for row in index.items if row.source=='request']
            orders={o.id:(o,username) for o,username in db.session.query(Order,Account.username).outerjoin(Account,Account.id==Order.account_id).filter(Order.id.in_(order_ids)).all()}
            requests={r.id:(r,username) for r,username in db.session.query(CommerceRequest,Account.username).join(Account,Account.id==CommerceRequest.account_id).filter(CommerceRequest.id.in_(request_ids)).all()}
            payment_rows=[(row.source,*(orders if row.source=='order' else requests)[row.id]) for row in index.items if row.id in (orders if row.source=='order' else requests)]
            photos=s.settings_many('receipt_photo:'+str(i) for i in order_ids)
            payment_verifications={v.order_id:v for v in PaymentVerification.query.filter(PaymentVerification.order_id.in_(order_ids)).all()}
            receipts={r.request_id for r in CommerceReceipt.query.filter(CommerceReceipt.request_id.in_(request_ids)).all()}
        order_pending=Order.query.filter(Order.state=='pending',Order.payment_ref.isnot(None)).count()
        pending=CommerceRequest.query.filter_by(state='pending').count()
        automatic_pending=Order.query.outerjoin(Account,Account.id==Order.account_id).filter(Order.state=='pending',automatic_order()).count()+CommerceRequest.query.join(Account,Account.id==CommerceRequest.account_id).filter(CommerceRequest.state=='pending',automatic_request()).count() if view=='payments' and auto_enabled else 0
        manual_pending=order_pending+pending-automatic_pending
        wallets=db.session.query(Wallet,Account.username).join(Account,Account.id==Wallet.account_id).order_by(Wallet.account_id).paginate(page=max(1,request.args.get('wallets',1,type=int)),per_page=25,error_out=False) if view=='wallets' else None
        balances={row.account_id:w.view(row.account_id) for row,_ in wallets.items} if view=='wallets' else {}
        return render_template('reseller/commerce_admin.html',cfg=cfg,products=c.PRODUCTS,currencies=c.CURRENCIES,display=w.display,page=index,state=state,view=view,kind=kind,q=q,payment_rows=payment_rows,
            payment_verifications=payment_verifications,receipt_photos={i:photos.get('receipt_photo:'+str(i)) for i in order_ids},receipts=receipts,wallets=wallets,balances=balances,
            order_pending=order_pending, pending=pending, manual_pending=manual_pending, automatic_pending=automatic_pending, queue=queue, focus=focus,section='resellers')

    @bp.get('/resellers/commerce/<int:rid>/receipt')
    @admin
    def commerce_receipt(rid):
        from .receipts import commerce_photo_response
        row=db.session.get(CommerceReceipt,rid) or abort(404)
        return commerce_photo_response(row)

    @bp.post('/resellers/commerce/<int:rid>/review')
    @admin
    def commerce_review(rid):
        action=request.form.get('decision')
        if action not in ('approve','reject') or (action=='approve' and request.form.get('verified')!='yes'):
            raise ValueError('Choose a decision and confirm the review.')
        row=db.session.get(CommerceRequest,rid) or abort(404)
        aid=row.account_id
        db.session.rollback()
        with s.account_operation(aid), settings_transaction(label='commerce:review'):
            a=db.session.get(Account,aid,with_for_update=True,populate_existing=True) or abort(404)
            if a.state=='deleted' or (action=='approve' and a.state!='active'):
                raise ValueError('Resolve account status before approving.')
            row=db.session.get(CommerceRequest,rid,with_for_update=True) or abort(404)
            c.review(a,row,action=='approve',current_user.username,request.form.get('note'))
        flash('Review recorded.','success')
        return redirect(url_for('reseller.admin_commerce'),code=303)

    @bp.get('/r/wallet/balance')
    @member()
    def member_wallet_balance():
        try:
            balance = w.view(g.reseller.id)
        except ValueError:
            return {'error': 'Wallet requires review'}, 409
        cfg = c.config()
        return {'account': g.reseller.id, 'available': balance['available'] if balance else '0',
                'currency': balance['currency'] if balance else (cfg.get('currency') or ''),
                'enabled': bool(cfg.get('enabled')), 'initialized': bool(balance)}, 200, {'Cache-Control': 'no-store'}

    @bp.get('/r/wallet')
    @member()
    def member_wallet():
        a=g.reseller;cfg=c.config()
        plans=Plan.query.filter_by(active=True).order_by(Plan.id.desc()).limit(100).all()
        owned=s.buyer_orders(account=a)
        pending_order=owned.filter_by(state='pending').order_by(Order.id.desc()).first()
        oid=request.args.get('order',type=int)
        order=owned.filter_by(id=oid).first_or_404() if oid is not None else pending_order
        wallet_hold=db.session.get(WalletHold,order.id) if order else None
        wallet_view=w.view(a.id)
        wallet_can_pay,wallet_after=checkout_balance(wallet_view,order)
        def plan_name(item):
            plan=db.session.get(Plan,item.plan_id) if not item.spec.get('plan_name') else None
            return item.spec.get('plan_name') or (plan.name if plan else 'Plan '+str(item.plan_id))
        history_kind=request.args.get('history_kind','activity')
        if history_kind not in ('activity','ledger'):history_kind='activity'
        history_page=max(1,request.args.get('page',1,type=int))
        activity_rows=[]
        if history_kind=='ledger':
            history=WalletEntry.query.filter_by(account_id=a.id).order_by(WalletEntry.id.desc()).paginate(page=history_page,per_page=20,error_out=False)
            activity_rows=[('ledger',e) for e in history.items]
        else:
            hidden=HiddenOrder.query.filter(HiddenOrder.account_id==a.id,HiddenOrder.order_id==Order.id).exists()
            oq=owned.filter(~hidden).with_entities(literal('order').label('source'),Order.id.label('id'),Order.created_at.label('created'))
            rq=CommerceRequest.query.filter_by(account_id=a.id).with_entities(literal('request').label('source'),CommerceRequest.id.label('id'),CommerceRequest.created_at.label('created'))
            history=paginate_index(union_all(oq.statement,rq.statement).subquery(),history_page)
            os={o.id:o for o in owned.filter(Order.id.in_([r.id for r in history.items if r.source=='order'])).all()}
            rs={r.id:r for r in CommerceRequest.query.filter_by(account_id=a.id).filter(CommerceRequest.id.in_([r.id for r in history.items if r.source=='request'])).all()}
            activity_rows=[(r.source,(os if r.source=='order' else rs)[r.id]) for r in history.items if r.id in (os if r.source=='order' else rs)]
        latest=owned.filter_by(state='approved').order_by(Order.id.desc()).first()
        current_name=a.spec.get('plan_name') or (latest.spec.get('plan_name') if latest else None) or 'Current plan'
        return render_template('reseller/commerce_member.html',account=a,reseller_mode=True,section='billing',HAS_NODES=False,HAS_SETTINGS=False,
            cfg=cfg,order=order,checkout_auto=oid is not None and request.headers.get('X-Finance-Fragment')!='1',wallet_hold=wallet_hold,wallet_display=w.display,plan_name=plan_name,order_hidden=bool(order and db.session.get(HiddenOrder,(a.id,order.id))),photo=s.setting('receipt_photo:'+str(order.id)) if order else None,current_name=current_name,renewal_status=s.renewal_status(a),slots=s.counts(a),usable=s.active(a),pending_order=pending_order,history=history,history_kind=history_kind,activity_rows=activity_rows,valid_payment=valid_payment,products=c.PRODUCTS,offers=c.offers(cfg),payment_terms=s.digest(str(cfg.get('currency'))+'\n'+str(cfg.get('instructions',''))),pending_deposits=w.display(sum(r.amount for r in CommerceRequest.query.filter_by(account_id=a.id,kind='deposit',state='pending',currency=cfg.get('currency')).all())),display=w.display,wallet=wallet_view,wallet_can_pay=wallet_can_pay,wallet_after=wallet_after,nonce=secrets.token_hex(16),renewal=db.session.get(WalletRenewal,a.id),plans=plans,terms_key=terms_key,recurring=s.setting('wallet_recurring:'+str(a.id),{}).get('enabled',False))

    @bp.post('/r/wallet/<any(deposit,addon,schedule,unschedule):action>')
    @member()
    def wallet_action(action):
        form=request.form
        evidence=None
        if action=='deposit':
            file=request.files.get('photo')
            if not file or not file.filename:raise ValueError('Attach your payment screenshot.')
            data,mime=uploaded_image(file)
            evidence=dict(source='workspace',proof='upload:'+hashlib.sha256(data).hexdigest(),image_enc=s.cipher().encrypt(data),mime=mime)
        with settings_transaction(label='commerce:'+action):
            a=_current_account()
            if action=='deposit':
                cfg=c.config()
                if form.get('payment_terms')!=s.digest(str(cfg.get('currency'))+'\n'+str(cfg.get('instructions',''))):raise ValueError('Payment details changed. Contact the administrator before paying again.')
                c.deposit(a,form.get('amount'),form.get('reference'),form.get('nonce'),expected_currency=form.get('currency'),evidence=evidence)
            elif action=='addon':c.addon(a,form.get('product'),form.get('quantity'),form.get('nonce'),expected_price=form.get('price'),expected_currency=form.get('currency'))
            elif action=='schedule':
                plan=db.session.get(Plan,form.get('plan_id',type=int) or 0)
                c.schedule(a,plan,form.get('terms'),recurring=form.get('recurring')=='yes')
            else:
                row=db.session.get(WalletRenewal,a.id)
                s.put('wallet_recurring:'+str(a.id),{'enabled':False})
                if row and row.state=='scheduled':row.state='cancelled';row.note='Cancelled by reseller.'
        flash('Request saved. Check its status below.','success')
        return redirect(url_for('reseller.member_wallet'),code=303)
