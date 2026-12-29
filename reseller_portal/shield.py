import secrets
import time
from flask import current_app, abort, flash, redirect, render_template, request, session, url_for
from flask_login import user_logged_in, user_logged_out
from sqlalchemy import select
from models import db


class Access(db.Model):
    __tablename__='shield_access'
    id=db.Column(db.String(48),primary_key=True)
    name=db.Column(db.String(80),nullable=False)
    role=db.Column(db.String(12),nullable=False)
    address=db.Column(db.String(64))
    country=db.Column(db.String(12))
    device=db.Column(db.String(200))
    started=db.Column(db.BigInteger,index=True)
    seen=db.Column(db.BigInteger)
    until=db.Column(db.BigInteger)
    ended=db.Column(db.String(30))
    alert=db.Column(db.String(120))
    section=db.Column(db.String(90))


class Freeze(db.Model):
    __tablename__='shield_freeze'
    id=db.Column(db.Integer,primary_key=True)
    until=db.Column(db.BigInteger,nullable=False)
    keeper=db.Column(db.String(48))


class Attempt(db.Model):
    __tablename__='shield_attempt'
    id=db.Column(db.Integer,primary_key=True)
    at=db.Column(db.BigInteger,index=True,nullable=False)
    address=db.Column(db.String(64),nullable=False,index=True)
    result=db.Column(db.String(32),nullable=False)


class Preferences(db.Model):
    __tablename__='shield_preferences'
    id=db.Column(db.Integer,primary_key=True)
    idle=db.Column(db.Integer,nullable=False,default=0)
    networks=db.Column(db.Text,nullable=False,default='')
    expires=db.Column(db.BigInteger,nullable=False,default=0)


class Factor(db.Model):
    __tablename__='shield_team_factor'
    staff=db.Column(db.Integer,primary_key=True)
    secret=db.Column(db.Text,nullable=False)
    counter=db.Column(db.BigInteger,nullable=False)


class Browser(db.Model):
    __tablename__='shield_browser'
    digest=db.Column(db.String(64),primary_key=True)
    name=db.Column(db.String(80),nullable=False)
    agent=db.Column(db.String(200),nullable=False)
    expires=db.Column(db.BigInteger,nullable=False)


def address():
    fn=current_app.extensions['shield_host'].get('_request_client_ip')
    return str((fn()[0] if fn else request.remote_addr) or 'unknown')[:64]


def allowed(ip,networks):
    from ipaddress import ip_address,ip_network
    try:return any(ip_address(ip) in ip_network(net) for net in networks.split())
    except ValueError:return False


def record(result):
    now=int(time.time())
    with db.engine.begin() as conn:
        conn.execute(Attempt.__table__.delete().where(Attempt.at<now-2592000))
        conn.execute(Attempt.__table__.insert().values(at=now,address=address(),result=result))


def notify(title,detail):
    host=current_app.extensions.get('shield_host',{})
    try:
        if host.get('_security_notify_enabled') and host['_security_notify_enabled']('login_success'):
            host['_send_telegram_event']('login_success',title,status='Shield',details=[('Change',detail)])
    except Exception:current_app.logger.warning('Shield alert delivery failed')


def browser_digest(token=None):
    from hashlib import sha256
    return sha256((token or request.cookies.get('wg_browser','')).encode()).hexdigest()


def verify_code(secret,code,last):
    import pyotp
    if not code.isascii() or not code.isdigit() or len(code)!=6:return None
    otp=pyotp.TOTP(secret)
    step=int(time.time())//30
    for counter in (step,step-1,step+1):
        if counter>last and secrets.compare_digest(otp.at(counter*30),code):return counter
    return None


def check_team_factor(row):
    from .service import decrypt
    factor=db.session.get(Factor,row.id,with_for_update=True)
    if not factor:return True
    code=request.form.get('twofa_code','').strip()
    step=verify_code(decrypt(factor.secret),code,factor.counter)
    if step is None:return False
    factor.counter=step
    return True


def activity(now):
    from datetime import datetime,timezone
    import sqlalchemy as sa
    start=now-now%86400-6*86400
    days=[dict(label=datetime.fromtimestamp(start+i*86400,timezone.utc).strftime('%d %b'),ok=0,failed=0,blocked=0) for i in range(7)]
    for model,col in [(Access,Access.started),(Attempt,Attempt.at)]:
        day=sa.cast(sa.func.floor(col/86400),db.Integer)
        status=sa.literal('ok') if model is Access else sa.case((Attempt.result=='Blocked','blocked'),else_='failed')
        for d,key,count in db.session.query(day,status,sa.func.count()).filter(col.between(start,now)).group_by(sa.literal_column('1'),sa.literal_column('2')):
            days[d-start//86400][key]=count
    return days,max(1,max(max(d[k] for k in ('ok','failed','blocked')) for d in days))


def install(app,host):
    app.extensions['shield_host']=host
    from sqlalchemy.exc import IntegrityError
    from .database import schema_lock
    with app.app_context(), schema_lock(db.engine):
        db.metadata.create_all(db.engine,tables=[m.__table__ for m in (Access,Freeze,Attempt,Preferences,Factor,Browser)])
        with db.engine.begin() as conn:
            if not conn.execute(select(Freeze.id)).first():
                try:
                    with conn.begin_nested():
                        conn.execute(Freeze.__table__.insert().values(id=1,until=0))
                except IntegrityError:
                    pass

    def admission():
        if request.endpoint!='login' or request.method!='POST':return
        now=int(time.time())
        pref=db.session.get(Preferences,1)
        restricted=pref and pref.expires>now and not allowed(address(),pref.networks)
        paused=db.session.get(Freeze,1).until>now
        denied=Attempt.query.filter(Attempt.address==address(),Attempt.at>now-900,Attempt.result!='Blocked').limit(10).count()>=10
        db.session.rollback()
        if paused or restricted or denied:
            record('Blocked')
            if denied:abort(429,description='Too many attempts. Try again in 15 minutes.')
            abort(403,description='Sign-in temporarily restricted.')
    app.before_request_funcs.setdefault(None,[]).insert(0,admission)

    def begin(sender,user,**kw):
        team=bool(session.get('staff_id'))
        if not team and not session.get('admin_binding'):return
        now=int(time.time())
        name=str(getattr(user,'username',user.get_id()))[:80]
        role='Team' if team else 'Admin'
        ip=host['_request_client_ip']()[0] if '_request_client_ip' in host else request.remote_addr
        ip=str(ip or 'unknown')[:64]
        device=request.user_agent.string[:200]
        code=''
        try:
            if host.get('_http_security_geo'):
                code=str(host['_http_security_geo'](ip).get('country_code') or '')[:12]
        except Exception:
            app.logger.warning('Shield location unavailable')
        sid=secrets.token_hex(24)
        with db.engine.begin() as conn:
            lock=conn.execute(select(Freeze.until).where(Freeze.id==1).with_for_update()).scalar_one()
            policy=conn.execute(select(Preferences.__table__).where(Preferences.id==1)).mappings().first()
            if lock>now or (policy and policy['expires']>now and not allowed(ip,policy['networks'])):
                session.clear()
                abort(403,description='Sign-in temporarily paused by the administrator.')
            last=conn.execute(select(Access.__table__).where(Access.name==name,Access.role==role).order_by(Access.started.desc()).limit(1)).mappings().first()
            alerts=[]
            known=conn.execute(select(Browser.digest).where(Browser.digest==browser_digest(),Browser.name==name,Browser.agent==device,Browser.expires>now)).first()
            if last:
                if last['address']!=ip and not known:alerts.append('New IP address')
                if last['device']!=device and not known:alerts.append('Browser changed')
                if code and last['country'] and code!=last['country']:alerts.append('Country changed')
            conn.execute(Access.__table__.delete().where(Access.until<now-2592000))
            conn.execute(Access.__table__.insert().values(id=sid,name=name,role=role,address=ip,country=code,device=device,
                started=now,seen=now,until=int(session['staff_until' if team else 'admin_until']),alert=', '.join(alerts)))
        session['shield_id']=sid
        if team:notify('Team sign-in',name)
        if alerts:
            flash('Shield · '+', '.join(alerts),'warning')
            if host.get('_send_telegram_event') and host.get('_security_notify_enabled'):
                try:
                    if host['_security_notify_enabled']('login_success'):
                        host['_send_telegram_event']('login_success','Shield sign-in alert',status=role,details=[('Account',name),('Change',', '.join(alerts))])
                except Exception:app.logger.warning('Shield notification failed')

    def end(sender,user,**kw):
        if session.get('shield_id'):
            with db.engine.begin() as conn:
                conn.execute(Access.__table__.update().where(Access.id==session['shield_id'],Access.ended.is_(None)).values(ended='Signed out'))

    user_logged_in.connect(begin,app,weak=False)
    user_logged_out.connect(end,app,weak=False)

    def verify():
        if request.endpoint in ('static','reseller.static'):return
        if not (session.get('admin_binding') or str(session.get('_user_id','')).startswith('team:')):return
        sid=session.get('shield_id')
        now=int(time.time())
        with db.engine.begin() as conn:
            row=conn.execute(select(Access.seen,Access.section).where(Access.id==sid,Access.until>now,Access.ended.is_(None))).first()
            idle=conn.execute(select(Preferences.idle).where(Preferences.id==1)).scalar() or 0
            if row and idle and now-row.seen>=idle*60:
                conn.execute(Access.__table__.update().where(Access.id==sid,Access.seen==row.seen).values(ended='Timed out'))
                row=None
            if row:
                section=request.endpoint if request.method=='POST' or request.endpoint in ('users','index','subscriptions_page','nodes') else None
                interactive=request.method not in ('GET','HEAD','OPTIONS') or request.headers.get('Sec-Fetch-Mode')=='navigate' or request.accept_mimetypes.best=='text/html'
                if (interactive or not idle) and (now-row.seen>=60 or (section and section!=row.section)):
                    conn.execute(Access.__table__.update().where(Access.id==sid).values(seen=now,section=section or row.section))
                return
        session.clear()
        if request.endpoint=='login':return
        if request.method=='GET' and request.accept_mimetypes.best=='text/html':return redirect(url_for('login'))
        abort(401)
    app.before_request_funcs.setdefault(None,[]).insert(0,verify)


def register(bp,admin):
    from datetime import datetime,timezone
    from flask_login import login_required

    @bp.route('/team/security',methods=['GET','POST'])
    @login_required
    def team_security():
        from .team_access import active_team
        from .staff_accounts import StaffAccount
        from .service import audit,encrypt,decrypt
        from .request_guard import reserve
        from werkzeug.security import check_password_hash
        from flask_wtf.csrf import validate_csrf
        from wtforms.validators import ValidationError
        import pyotp
        from cryptography.fernet import InvalidToken

        member=active_team()
        if member is None:abort(403)
        if not current_app.testing and not request.is_secure:abort(403)
        rid,revision,username=member.id,member.version,member.username
        now=int(time.time())
        pending=session.get('team_factor_setup')
        if not isinstance(pending,list) or len(pending)!=5 or pending[:3]!=[rid,revision,session.get('shield_id')] or type(pending[3]) is not int or pending[3]<=now or not isinstance(pending[4],str):
            pending=None
            session.pop('team_factor_setup',None)
        factor=db.session.get(Factor,rid)
        if factor:
            pending=None
            session.pop('team_factor_setup',None)
        setup_key = None
        if pending:
            try:
                setup_key = decrypt(pending[4])
                # Validate before generating QR or checking a code; stale encrypted
                # enrollment data must not prevent access to the security page.
                pyotp.TOTP(setup_key).now()
            except (InvalidToken, ValueError, TypeError):
                pending = None
                setup_key = None
                session.pop('team_factor_setup',None)
                flash('Authenticator setup expired. Confirm your password to start again.','warning')
        if request.method=='POST':
            try:validate_csrf(request.form.get('csrf_token'))
            except ValidationError:abort(400)
            action=request.form.get('action')
            if action=='cancel':
                session.pop('team_factor_setup',None)
                return redirect(url_for('reseller.team_security'),303)
            if action not in ('begin','confirm') or factor:abort(409)
            if not reserve([('team-factor:'+str(rid),10,900)]):abort(429)
            if action=='begin':
                password=request.form.get('password','')
                if len(password)>256 or not check_password_hash(member.password_hash,password):
                    flash('Current password is incorrect.','danger')
                    return redirect(url_for('reseller.team_security'),303)
                session['team_factor_setup']=[rid,revision,session.get('shield_id'),now+600,encrypt(pyotp.random_base32())]
                return redirect(url_for('reseller.team_security'),303)
            if not pending:abort(409,description='Start setup again.')
            # Lock the identity; any concurrent password, grant or administrator
            # factor change invalidates this enrollment.
            row=db.session.get(StaffAccount,rid,with_for_update=True,populate_existing=True)
            if not row or not row.enabled or row.owner_id is not None or row.version!=revision or db.session.get(Factor,rid):
                abort(409)
            step=verify_code(setup_key,request.form.get('code','').strip(),0)
            if step is None:
                flash('Enter a current six-digit code from your authenticator.','danger')
                return redirect(url_for('reseller.team_security'),303)
            db.session.add(Factor(staff=rid,secret=pending[4],counter=step))
            row.version+=1
            Access.query.filter(Access.role=='Team',Access.name==username,Access.ended.is_(None)).update({'ended':'Factor changed'})
            audit('team:'+str(rid),'shield_confirm',username)
            db.session.commit()
            notify('Team 2FA enabled',username)
            from flask_login import logout_user
            logout_user()
            session.clear()
            flash('Authenticator enabled. Sign in with your password and the next fresh code.','success')
            return redirect(url_for('login'),303)
        qr_image = None
        if setup_key:
            # Render locally; never send a TOTP secret to a QR-code service.
            from io import BytesIO
            from base64 import b64encode
            import qrcode
            from panel_core.qr import PNGImage
            uri = pyotp.TOTP(setup_key).provisioning_uri(name=username, issuer_name='WG Panel Team')
            buf = BytesIO()
            qrcode.make(uri, image_factory=PNGImage).save(buf, format='PNG')
            qr_image = 'data:image/png;base64,' + b64encode(buf.getvalue()).decode('ascii')
        return render_template('reseller/team-security.html',enrolled=bool(factor),
            setup_key=setup_key, qr_image=qr_image, username=username),200,{'Cache-Control':'private, no-store'}

    @bp.route('/shield',methods=['GET','POST'])
    @admin
    def shield():
        now=int(time.time())
        sid=session.get('shield_id')
        if not sid or not session.get('admin_binding'):abort(403)
        from .staff_accounts import StaffAccount
        from .service import encrypt,decrypt
        from models import AdminAccount
        from ipaddress import ip_network
        import pyotp
        if request.method=='POST':
            from flask_wtf.csrf import validate_csrf
            from wtforms.validators import ValidationError
            try:validate_csrf(request.form.get('csrf_token'))
            except ValidationError:abort(400)
            lock=db.session.get(Freeze,1,with_for_update=True)
            active=Access.query.filter(Access.id!=sid,Access.ended.is_(None),Access.until>now)
            action=request.form.get('action')
            me=db.session.get(Access,sid,populate_existing=True)
            if not me or me.ended or me.until<=now or me.role!='Admin':abort(403)
            section='protection' if action in ('policy','trust','forget') else 'accounts' if action in ('setup','confirm','remove') else 'sessions'
            response=redirect(url_for('reseller.shield',_anchor=section),code=303)
            if action in ('policy','trust','setup','confirm','remove'):
                from panel_core.controller_credentials import recent_login
                from panel_core.auth_security import ADMIN_SESSION_SECONDS
                if not recent_login(session.get('admin_until'),time.time(),session_seconds=ADMIN_SESSION_SECONDS):
                    abort(403,description='Sign in again before changing protection settings.')
            if action=='policy':
                idle=request.form.get('idle',type=int)
                raw=request.form.get('networks','').replace(',',' ').split()
                if idle not in (0,15,30,60,120) or len(raw)>20:abort(400)
                try:nets=' '.join(str(ip_network(n)) for n in raw)
                except ValueError:abort(400,description='Enter valid addresses or CIDR networks.')
                if nets and not allowed(address(),nets):abort(400,description='Include your current IP address.')
                db.session.merge(Preferences(id=1,idle=idle,networks=nets,expires=now+86400 if nets else 0))
            elif action=='trust':
                if not request.is_secure and not current_app.testing:abort(403)
                token=secrets.token_urlsafe(32)
                Browser.query.filter((Browser.digest==browser_digest())|(Browser.expires<=now)).delete()
                db.session.add(Browser(digest=browser_digest(token),name=me.name,agent=me.device,expires=now+2592000))
                response.set_cookie('wg_browser',token,secure=True,httponly=True,samesite='Lax',max_age=2592000)
            elif action=='forget':
                Browser.query.filter_by(name=me.name).delete()
                response.delete_cookie('wg_browser',secure=True,httponly=True,samesite='Lax')
            elif action in ('setup','confirm','remove'):
                row=StaffAccount.query.filter_by(id=request.form.get('staff',type=int),owner_id=None).with_for_update().first_or_404()
                factor=db.session.get(Factor,row.id)
                if action=='setup':
                    if factor:abort(409)
                    session['factor_setup']=[sid,row.id,now+600,encrypt(pyotp.random_base32())]
                    return response
                if action=='confirm':
                    pending=session.get('factor_setup')
                    if factor or not pending or pending[:2]!=[sid,row.id] or pending[2]<=now:abort(409)
                    step=verify_code(decrypt(pending[3]),request.form.get('code','').strip(),0)
                    if step is None:abort(400,description='Check the authenticator code and try again.')
                    db.session.add(Factor(staff=row.id,secret=pending[3],counter=step))
                    session.pop('factor_setup',None)
                elif factor:db.session.delete(factor)
                else:abort(409)
                row.version+=1
                active.filter(Access.role=='Team',Access.name==row.username).update({'ended':'Factor changed'})
            elif action=='revoke':
                active.filter(Access.id==request.form.get('id')).update({'ended':'Revoked'})
            elif action in ('freeze','others'):
                if action=='freeze':
                    lock.keeper=sid
                    minutes=request.form.get('minutes',15,type=int)
                    if minutes not in (5,15,30,60):abort(400)
                    lock.until=now+minutes*60
                active.update({'ended':'Revoked'})
            elif action=='resume' and lock.keeper==sid:lock.until=0
            else:abort(400)
            from .service import audit
            audit(str(db.session.get(Access,sid).name),'shield_'+action,'Browser sessions')
            db.session.commit()
            notify('Shield settings changed',action)
            return response
        pref=db.session.get(Preferences,1) or Preferences(id=1,idle=0,networks='',expires=0)
        if pref.idle:
            Access.query.filter(Access.seen<=now-pref.idle*60,Access.ended.is_(None),Access.until>now).update({'ended':'Timed out'})
            db.session.commit()
        live=Access.query.filter(Access.ended.is_(None),Access.until>now).order_by(Access.seen.desc()).all()
        search=request.args.get('q','').strip()[:80]
        valid=request.args.get('result','all')
        success=Access.query
        failures=Attempt.query
        if search:
            success=success.filter(Access.name.contains(search,autoescape=True)|Access.address.contains(search,autoescape=True))
            failures=failures.filter(Attempt.address.contains(search,autoescape=True))
        if valid=='blocked':failures=failures.filter_by(result='Blocked')
        if valid=='failed':failures=failures.filter(Attempt.result!='Blocked')
        history=success.order_by(Access.started.desc()).limit(50).all() if valid in ('all','success') else []
        if valid!='success':
            history+= [dict(name=a.result,started=a.at,address=a.address,failed=True) for a in failures.order_by(Attempt.at.desc()).limit(50)]
        history=sorted(history,key=lambda a:a['started'] if isinstance(a,dict) else a.started,reverse=True)[:50]
        days,peak=activity(now)
        me=db.session.get(Access,sid)
        owner=AdminAccount.query.filter_by(username=me.name).first()
        pending=session.get('factor_setup')
        setup=(pending[1],decrypt(pending[3])) if pending and pending[0]==sid and pending[2]>now else None
        options=dict(days=days,peak=peak,pref=pref,ip=address(),admin_factor=bool(owner and owner.twofa_enabled),
            trusted=Browser.query.filter(Browser.name==me.name,Browser.expires>now).count(),
            members=StaffAccount.query.filter_by(owner_id=None).order_by(StaffAccount.username).all(),
            factors={x.staff for x in Factor.query.all()},setup=setup,search=search,result=valid)
        staff_names={str(m.id):m.username for m in options['members']}
        import sqlalchemy as sa
        latest={}
        if staff_names:
            ranked=db.session.query(Access.id,sa.func.row_number().over(
                partition_by=Access.name,order_by=(Access.started.desc(), Access.id.desc())
            ).label("position")).filter(Access.role=="Team",Access.name.in_(staff_names.values())).subquery()
            rows=Access.query.join(ranked,ranked.c.id==Access.id).filter(ranked.c.position==1).all()
            by_name={r.name:r for r in rows}
            latest={m.id:by_name.get(m.username) for m in options['members']}
        known=Browser.query.filter(Browser.digest==browser_digest(),Browser.name==me.name,
            Browser.agent==me.device,Browser.expires>now).first()
        options.update(staff_names=staff_names,team_latest=latest,recognized_until=known.expires if known else 0,
            admin_names={str(i):u for i,u in db.session.query(AdminAccount.id,AdminAccount.username)})
        from .models import Audit
        events=Audit.query.filter(Audit.action.in_(['staff_created','staff_disabled']) | Audit.action.like('team%') | Audit.action.like('shield%') | Audit.actor.like('team:%')).order_by(Audit.id.desc()).limit(25).all()
        return render_template('reseller/shield.html',**options,live=live,history=history,events=events,sid=sid,
            stamp=lambda t:datetime.fromtimestamp(t,timezone.utc).strftime('%Y-%m-%d %H:%M'),
            freeze=db.session.get(Freeze,1).until,now=now),200,{'Cache-Control':'private, no-store'}
