import hashlib
import hmac
import time
from datetime import datetime
from flask import flash, abort, current_app, redirect, render_template, request, session, url_for
from flask_login import current_user
from werkzeug.security import generate_password_hash, check_password_hash
from models import db, AdminAccount
from sqlalchemy import func
from .team_access import TeamPermissions, TeamTelegramIdentity, grants_for
from .team_policy import GRANTS, normalize
from .models import Account, Ownership
from .finance_reports import report
from .request_guard import reserve
from . import service as s


class StaffAccount(db.Model):
    __tablename__ = 'rp_staff_account'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(24), nullable=False)
    owner_id = db.Column(db.Integer, nullable=True, index=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    version = db.Column(db.Integer, nullable=False, default=1)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

ROLES = {'observer':'View monitoring summary', 'support':'View customer counts and access status', 'billing':'View billing and payment information'}


def register(bp, admin, member):
    def permitted(owner, role):
        if owner is None:return role in ROLES or role=='custom'
        grants=set(owner.spec.get('permissions',[]))
        return bool(owner.state=='active' and owner.spec.get('panel_access') and s.active(owner) and 'staff_accounts' in grants and (role=='billing' or (role in ('support','observer') and 'dashboard' in grants)))

    def binding(row):
        return hmac.new(current_app.secret_key.encode() if isinstance(current_app.secret_key,str) else current_app.secret_key, (str(row.id)+":"+str(row.owner_id)+":"+row.password_hash).encode(), hashlib.sha256).hexdigest()

    def bind_telegram(row):
        # Old forms omitting the new field retain the existing optional binding.
        if 'telegram_id' not in request.form:
            return
        from panel_core.telegram_security import valid_id, actor_allowed
        from pathlib import Path
        uid=request.form.get('telegram_id','').strip()
        existing=db.session.get(TeamTelegramIdentity,row.id)
        if not request.form.get('telegram_enabled'):
            if existing:db.session.delete(existing)
            return
        if not valid_id(uid):
            abort(400,description='Enter a positive numeric Telegram user ID.')
        if actor_allowed(Path(current_app.instance_path)/'telegram_admins.json',uid):
            abort(409,description='This Telegram ID is already an administrator recipient. Use a distinct team Telegram account.')
        other=TeamTelegramIdentity.query.filter_by(telegram_id=uid).first()
        if other and other.staff_id!=row.id:
            abort(409,description='This Telegram user ID is already assigned to another team account.')
        if existing:existing.telegram_id=uid
        else:db.session.add(TeamTelegramIdentity(staff_id=row.id,telegram_id=uid))

    def manage(owner=None):
        oid=owner.id if owner else None
        actor='reseller:'+str(oid) if owner else str(current_user.get_id())
        issued = None
        if request.method == 'POST':
            if owner is None:
                from panel_core.controller_credentials import recent_login
                from panel_core.auth_security import ADMIN_SESSION_SECONDS
                if not recent_login(session.get('admin_until'),time.time(),session_seconds=ADMIN_SESSION_SECONDS):
                    flash('For security, sign in again before changing team accounts. Then retry the operation.', 'warning')
                    return redirect(url_for('login', next=url_for('reseller.staff_manage')), code=303)
            action=request.form.get('action')
            if action=='create':
                import re
                username=(request.form.get('username') or '').strip().lower()
                password=request.form.get('password') or ''
                role=request.form.get('role') if owner else 'custom'
                if owner is None and not password:
                    import secrets
                    password=secrets.token_urlsafe(24)
                if owner is None:
                    try:grants=normalize(request.form.getlist('permissions'))
                    except ValueError:abort(400)
                    if not grants:abort(400,description='Choose at least one permission.')
                    if AdminAccount.query.filter(func.lower(AdminAccount.username)==username).first():abort(409,description='Username already in use.')
                if not re.fullmatch(r'[a-z0-9_.-]{3,64}',username) or not 14<=len(password)<=256 or not permitted(owner,role):
                    abort(400,description='Invalid staff credentials or role.')
                if StaffAccount.query.filter_by(username=username).first():abort(409)
                if owner:
                    owner=db.session.get(Account,oid,with_for_update=True,populate_existing=True)
                    if owner is None or not permitted(owner,role):abort(403)
                    if StaffAccount.query.filter_by(owner_id=oid,enabled=True).count()>=10:abort(409,description='Staff limit reached.')
                row=StaffAccount(username=username,password_hash=generate_password_hash(password),role=role,owner_id=oid)
                db.session.add(row)
                if owner is None:
                    from sqlalchemy.exc import IntegrityError
                    try:db.session.flush()
                    except IntegrityError:db.session.rollback();abort(409)
                    db.session.add(TeamPermissions(staff_id=row.id,grants=grants))
                    bind_telegram(row)
                    issued={'username':username,'password':password}
                s.audit(actor,'staff_created',username)
                from sqlalchemy.exc import IntegrityError
                try:db.session.commit()
                except IntegrityError:db.session.rollback();abort(409)
            elif action in ('edit','reset','enable') and owner is None:
                row=StaffAccount.query.filter_by(id=request.form.get('id',type=int),owner_id=None).with_for_update().first_or_404()
                if action=='edit':
                    import re
                    username=(request.form.get('username') or '').strip().lower()
                    if not re.fullmatch(r'[a-z0-9_.-]{3,64}',username):abort(400)
                    if AdminAccount.query.filter(func.lower(AdminAccount.username)==username).first() or StaffAccount.query.filter(StaffAccount.username==username,StaffAccount.id!=row.id).first():abort(409)
                    try:grants=normalize(request.form.getlist('permissions'))
                    except ValueError:abort(400)
                    if not grants:abort(400,description='Choose at least one permission.')
                    row.username=username;row.role='custom'
                    policy=db.session.get(TeamPermissions,row.id)
                    if policy:policy.grants=grants
                    else:db.session.add(TeamPermissions(staff_id=row.id,grants=grants))
                    bind_telegram(row)
                elif action=='reset':
                    import secrets
                    password=request.form.get('password') or secrets.token_urlsafe(24)
                    if not 14<=len(password)<=256:abort(400)
                    row.password_hash=generate_password_hash(password)
                    issued={'username':row.username,'password':password}
                else:
                    if not grants_for(row):abort(400,description='Set permissions before enabling this account.')
                    row.enabled=True
                row.version+=1
                s.audit(actor,'team_'+action,row.username)
                from sqlalchemy.exc import IntegrityError
                try:db.session.commit()
                except IntegrityError:db.session.rollback();abort(409)
            elif action=='disable':
                row=StaffAccount.query.filter_by(id=request.form.get('id',type=int),owner_id=oid).with_for_update().first_or_404()
                row.enabled=False;row.version+=1
                s.audit(actor,'staff_disabled',row.username);db.session.commit()
            else:abort(400)
            if owner is None:
                from .shield import notify
                notify('Team access changed',action)
            if issued is None:
                return redirect(url_for('reseller.member_staff_manage' if owner else 'reseller.staff_manage'),code=303)
        rows=StaffAccount.query.filter_by(owner_id=oid).order_by(StaffAccount.id.desc()).limit(200).all()
        template='reseller/staff_manage.html' if owner else 'reseller/team_manage.html'
        return render_template(template,staff=rows,roles={k:v for k,v in ROLES.items() if permitted(owner,k)},reseller_mode=bool(owner),account=owner,section='staff',grant_labels=GRANTS,staff_grants={row.id:grants_for(row) for row in rows} if not owner else {},team_telegram={item.staff_id:item.telegram_id for item in TeamTelegramIdentity.query.filter(TeamTelegramIdentity.staff_id.in_([r.id for r in rows])).all()} if not owner else {},issued=issued),200,{'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer'}

    @bp.route('/resellers/staff', methods=['GET','POST'])
    @admin
    def staff_manage():
        return manage()

    @bp.route('/r/staff', methods=['GET','POST'])
    @member('staff_accounts')
    def member_staff_manage():
        from flask import g
        return manage(g.reseller)

    @bp.route('/staff/login',methods=['GET','POST'])
    def staff_login():
        if not current_app.testing and not request.is_secure:abort(403)
        if request.method=='POST':
            username=(request.form.get('username') or '').strip().lower();password=request.form.get('password') or ''
            if len(username)>64 or len(password)>256:abort(400)
            ip=hashlib.sha256((request.remote_addr or '?').encode()).hexdigest()
            db.session.rollback()
            if not reserve([('staff-login-ip:'+ip,20,900),('staff-login-name:'+hashlib.sha256(username.encode()).hexdigest(),30,900)]):abort(429)
            row=StaffAccount.query.filter_by(username=username).first()
            if row and row.owner_id is None:
                return redirect(url_for('login'),code=303)
            if not row:
                hashlib.scrypt(password.encode(),salt=b'wg-staff-dummy',n=32768,r=8,p=1,maxmem=64*1024*1024)
            if not row or not row.enabled or not check_password_hash(row.password_hash,password) or not permitted(db.session.get(Account,row.owner_id) if row.owner_id is not None else None,row.role) or (row.owner_id is not None and db.session.get(Account,row.owner_id) is None):
                return render_template('reseller/staff_login.html',error='Invalid credentials or access unavailable.'),401
            session.clear();session.update(staff_id=row.id,staff_version=row.version,staff_binding=binding(row),staff_until=int(time.time())+3600)
            return redirect(url_for('reseller.staff_home'),code=303)
        return render_template('reseller/staff_login.html')

    @bp.get('/staff')
    def staff_home():
        row=db.session.get(StaffAccount,session.get('staff_id')) if session.get('staff_id') else None
        if not row or not row.enabled or row.version!=session.get('staff_version') or not hmac.compare_digest(binding(row),str(session.get('staff_binding',''))) or session.get('staff_until',0)<time.time() or row.role not in ROLES:
            session.clear();return redirect(url_for('reseller.staff_login'))
        if row.owner_id is None:
            session.clear();return redirect(url_for('login'),code=303)
        owner=db.session.get(Account,row.owner_id) if row.owner_id is not None else None
        if (row.owner_id is not None and owner is None) or not permitted(owner,row.role):
            session.clear();abort(403)
        metrics=None;financial=None
        if row.role in ('observer','support'):
            owned=Ownership.query.filter_by(deleted=False)
            if owner:
                owned=owned.filter_by(account_id=owner.id)
                metrics={'Assigned peer records':owned.filter(Ownership.peer_id.isnot(None)).count(),'Blocked peer records':owned.filter_by(blocked=True).count(),'Subscriptions':owned.filter(Ownership.subscription_id.isnot(None)).with_entities(Ownership.subscription_id).distinct().count()}
            else:
                metrics={'Reseller accounts':Account.query.filter(Account.state!='deleted').count(),'Active reseller accounts':Account.query.filter_by(state='active').count(),'Assigned peer records':owned.filter(Ownership.peer_id.isnot(None)).count()}
        elif row.role=='billing':financial=report(owner,days=30)
        return render_template('reseller/staff_home.html',staff=row,role=ROLES[row.role],metrics=metrics,report=financial)

    @bp.post('/staff/logout')
    def staff_logout():
        session.clear();return redirect(url_for('reseller.staff_login'),code=303)
