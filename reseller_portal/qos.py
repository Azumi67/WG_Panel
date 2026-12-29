"""Local VPN speed policies. The leader reconciles one owned nft table."""
import fcntl
import json
import os
import re
import shutil
import subprocess
import threading
import time
from flask import abort, flash, g, has_request_context, redirect, render_template, request, session, url_for
from sqlalchemy import inspect, or_, cast, String, literal
from panel_core.qos_runtime import runtime_digest, effective_ceiling
from panel_core.inventory_paging import page_query, admin_inventory_query
from panel_core.qos_directory import directory_options, policy_page, directory_links
from models import db, Peer, InterfaceConfig, Subscription, SubscriptionPeer
from panel_core.traffic_values import _traffic_host_addresses
from .models import Account, Ownership

TABLE='wgpanel_qos'
from panel_core.qos_values import KEYS, speed


class Policy(db.Model):
    __tablename__='rp_speed_limits'
    scope=db.Column(db.String(48), primary_key=True)
    down=db.Column(db.Integer,nullable=False,default=0)
    up=db.Column(db.Integer,nullable=False,default=0)
    fair=db.Column(db.Boolean,nullable=False,default=False)


def migrate(conn):
    inspector=inspect(conn)
    for table in ('peer','subscription'):
        if inspector.has_table(table):
            columns={c['name'] for c in inspector.get_columns(table)}
            for key in KEYS:
                if key not in columns:
                    conn.exec_driver_sql(f'ALTER TABLE {table} ADD COLUMN {key} INTEGER NOT NULL DEFAULT 0')


def enabled():
    return db.session.get(Policy,'enabled') is not None


def admin_write_allowed():
    if not has_request_context() or session.get('staff_id') or session.get('rp_id'):
        return False
    if session.get('admin_binding'):
        return True
    # The request decorator sets these only after authenticating the named
    # controller and checking the specific route's write scope and bot actor.
    principal = getattr(g,'controller_api_principal','')
    return (principal.startswith('controller:') and principal != 'controller:legacy'
            and getattr(g,'controller_api_scope',None) in ('peers.write','subscriptions.write'))


def customer_available(account, interfaces):
    return bool(interfaces and enabled() and
                (account is None or 'qos' in account.spec.get('permissions',[])) and
                all(i is not None and not getattr(i,'node_id',None) and ':' not in (getattr(i,'name','') or '') for i in interfaces))


def ceiling_values(account):
    p = db.session.get(Policy,'account-'+str(account.id))
    return dict(qos_down=p.down if p else 0,qos_up=p.up if p else 0)


def values(data,account=None):
    if not hasattr(data,'get'):raise ValueError('Expected settings.')
    if not any(k in data for k in KEYS):return {}
    if not all(k in data for k in KEYS):raise ValueError('Provide both download and upload limits.')
    if account is None and not admin_write_allowed():
        raise ValueError('Admin access is required for speed limits.')
    result={k:speed(data.get(k)) for k in KEYS}
    if account is not None:
        if 'qos' not in account.spec.get('permissions',[]):
            raise ValueError('Speed management is disabled for this reseller.')
        ceiling=db.session.get(Policy,'account-'+str(account.id))
        if ceiling and any(limit and result[k]>limit for k,limit in zip(KEYS,(ceiling.down,ceiling.up))):
            raise ValueError('Requested speed exceeds the reseller ceiling.')
    if not enabled():
        raise ValueError('Enable speed limits in QoS first.')
    if str(data.get('scope') or '').lower()=='node':
        raise ValueError('Speed limits require a local interface.')
    return result


def update(resource,data,account=None):
    for k,v in values(data,account).items():setattr(resource,k,v)


def collect():
    policies={p.scope:p for p in Policy.query.all()}
    if 'enabled' not in policies:return {},set(),0
    devices={i.id:i for i in db.session.query(InterfaceConfig.id,InterfaceConfig.node_id,InterfaceConfig.name)}
    # Only capped subscriptions and capped account ownership can contribute a
    # customer rule. Keep the uncapped population out of Python.
    sub_cap=or_(Subscription.qos_down>0,Subscription.qos_up>0)
    account_cap=or_(Policy.down>0,Policy.up>0)
    owned_query=db.session.query(Ownership.peer_id,Ownership.account_id).join(Policy,Policy.scope==literal('account-')+cast(Ownership.account_id,String)).filter(Ownership.deleted.is_(False),Ownership.peer_id.isnot(None),account_cap)
    owners=dict(owned_query.all())
    links={}
    linked_query=db.session.query(SubscriptionPeer.peer_id,SubscriptionPeer.subscription_id).join(Subscription,Subscription.id==SubscriptionPeer.subscription_id).filter(sub_cap)
    for pid,sid in linked_query:
        links.setdefault(pid,[]).append(sid)
    subs={s.id:(s.qos_down,s.qos_up) for s in db.session.query(Subscription.id,Subscription.qos_down,Subscription.qos_up).filter(sub_cap)}
    groups={}
    fair=set()
    skipped=0
    def add(key,pair,iface,ips):
        if not any(pair):return
        if not re.fullmatch('[A-Za-z0-9_.:-]{1,15}',iface):raise ValueError('Invalid local device')
        group=groups.setdefault(key,(pair,{}))[1]
        group.setdefault(iface,set()).update(ips)
    for iid,iface in devices.items():
        limit=policies.get('interface-'+str(iid))
        if limit and not iface.node_id:
            add('i'+str(iid),(limit.down,limit.up),iface.name,[])
            if limit.fair:fair.add(iface.name)
    candidate_peers=db.session.query(Peer.id,Peer.iface_id,Peer.address,Peer.qos_down,Peer.qos_up).filter(or_(Peer.qos_down>0,Peer.qos_up>0,Peer.id.in_(linked_query.with_entities(SubscriptionPeer.peer_id).statement),Peer.id.in_(owned_query.with_entities(Ownership.peer_id).statement)))
    for pid,iid,address,down,up in candidate_peers:
        iface=devices.get(iid)
        aid=owners.get(pid)
        cap=policies.get('account-'+str(aid))
        rates=[('p'+str(pid),(down,up))]
        rates.extend(('s'+str(sid),subs[sid]) for sid in links.get(pid,[]) if sid in subs)
        if cap:rates.append(('a'+str(aid),(cap.down,cap.up)))
        if not any(any(pair) for _,pair in rates):continue
        ips=_traffic_host_addresses(address)
        if not iface or iface.node_id or not ips:
            skipped+=1
            continue
        for key,pair in rates:add(key,pair,iface.name,ips)
    return groups,fair,skipped


def rules(groups,exists):
    lines=['delete table inet '+TABLE] if exists else []
    if not groups:return lines
    lines.append('table inet '+TABLE+' {')
    chain=[]
    for key,(pair,targets) in sorted(groups.items()):
        for direction,rate in enumerate(pair):
            if not rate:continue
            name=f'{key}_{direction}'
            lines.append(f' limit {name} {{ rate over {rate*125000} bytes/second burst {max(16384,rate*12500)} bytes; }}')
            iface,field=('oifname','daddr') if direction==0 else ('iifname','saddr')
            for device,ips in sorted(targets.items()):
                prefix=f'  {iface} "{device}"'
                if key.startswith('i'):
                    chain.append(f'{prefix} limit name "{name}" counter drop')
                    continue
                for family in ['ip','ip6']:
                    addresses=sorted(ip for ip in ips if (":" in ip)==(family=='ip6'))
                    if addresses:
                        chain.append(prefix+' '+family+' '+field+' { '+', '.join(addresses)+' } limit name "'+name+'" counter drop')
    return lines+[' chain forward { type filter hook forward priority -5; policy accept;']+chain+[' }','}']


def run(args,source=None):
    result=subprocess.run(args,input=source,text=True,capture_output=True,timeout=12,env={**os.environ,'LC_ALL':'C'})
    if result.returncode:raise RuntimeError((result.stderr or 'Network command failed')[:240])
    return result.stdout


def reconcile(folder,force=False):
    from pathlib import Path
    base=Path(folder)
    error=base/'qos-error.txt'
    # Keep status/error publication inside the same lock as host mutations.
    with (base/'qos.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        try:
            problems=_reconcile_locked(base,force)
            if problems:
                error.write_text('; '.join(problems)[:280])
                return False
            error.unlink(missing_ok=True)
            return True
        except Exception as exc:
            error.write_text(str(exc)[:280])
            raise
        finally:
            db.session.remove()


def _reconcile_locked(base,force):
    from pathlib import Path
    from hashlib import sha256
    state=base/'qos-state.json'
    old=json.loads(state.read_text()) if state.exists() else {}
    if not isinstance(old,dict) or not isinstance(old.get('fair',[]),list) or any(
            not isinstance(i,str) or not re.fullmatch('[A-Za-z0-9_.:-]{1,15}',i) for i in old.get('fair',[])):
        raise ValueError('Invalid QoS state; inspect owned queues before recovery.')
    groups,fair,skipped=collect()
    db.session.remove()
    owned=set(old.get('fair',[]))
    signature=sha256('\n'.join(rules(groups,False)).encode()).hexdigest()
    observed=old.get('observed')
    committed_signature=old.get('signature')
    committed_groups=old.get('groups',0)
    problems=[]
    if skipped:problems.append(f'{skipped} peer connections with configured limits are unsupported or have no valid address.')
    def save(applied=False):
        tmp=state.with_suffix('.tmp')
        tmp.write_text(json.dumps(dict(applied=applied,signature=committed_signature,observed=observed,
            fair=sorted(owned),groups=committed_groups,skipped=skipped,checked=int(time.time()),
            problems=len(problems))))
        tmp.replace(state)
    # Never report a verified policy while reconciliation is in progress.
    save()
    nft=shutil.which('nft')
    if not nft:
        if groups or fair or owned or old.get('groups') or old.get('observed') or force:
            raise RuntimeError('Install nftables on the panel host.')
        # No known rules to apply, but the runtime cannot be inspected.
        return problems
    tables=run([nft,'list','tables']).splitlines()
    exists='table inet '+TABLE in [line.strip() for line in tables]
    current=runtime_digest(run([nft,'-j','list','table','inet',TABLE])) if exists and groups else None
    if force or exists!=bool(groups) or old.get('signature')!=signature or (exists and current!=old.get('observed')):
        script=rules(groups,exists)
        if script:
            run([nft,'-f','-'],'\n'.join(script)+'\n')
            if not groups and 'table inet '+TABLE in [line.strip() for line in run([nft,'list','tables']).splitlines()]:
                raise RuntimeError('QoS table still present after removal.')
        current=runtime_digest(run([nft,'-j','list','table','inet',TABLE])) if groups else None
    observed=current
    committed_signature=signature
    committed_groups=len(groups)
    save()
    for iface in sorted(fair|owned):
        try:
            if not re.fullmatch('[A-Za-z0-9_.:-]{1,15}',iface):raise ValueError('Invalid interface')
            tc=shutil.which('tc')
            if not tc:raise RuntimeError('Install iproute2 for fair queuing.')
            if not (Path('/sys/class/net')/iface).exists():
                if iface in fair:raise ValueError(f'{iface} is offline. Fair queuing is pending.')
                owned.discard(iface)
                save()
                continue
            rows=json.loads(run([tc,'-j','qdisc','show','dev',iface]))
            root=next((x for x in rows if x.get('root')), {})
            ours=iface in owned and root.get('kind')=='fq_codel' and root.get('handle')=='71ab:'
            if not ours and iface in owned:
                # The recorded queue disappeared or was replaced. Do not keep
                # a stale claim over an unrelated qdisc.
                owned.discard(iface)
                save()
            if iface in fair and not ours:
                if root.get('kind') not in (None,'noqueue'):raise ValueError(f'{iface} already has a queue. Left unchanged.')
                run([tc,'qdisc','add','dev',iface,'root','handle','71ab:','fq_codel'])
                owned.add(iface)
                save()
                verified=json.loads(run([tc,'-j','qdisc','show','dev',iface]))
                if not any(x.get('root') and x.get('kind')=='fq_codel' and x.get('handle')=='71ab:' for x in verified):
                    raise RuntimeError('Fair queue could not be verified after creation.')
            elif iface not in fair:
                if ours:
                    run([tc,'qdisc','del','dev',iface,'root','handle','71ab:'])
                    verified=json.loads(run([tc,'-j','qdisc','show','dev',iface]))
                    if any(x.get('root') and x.get('kind')=='fq_codel' and x.get('handle')=='71ab:' for x in verified):
                        raise RuntimeError('Fair queue still present after removal.')
                owned.discard(iface)
                save()
        except Exception as exc:
            # A conflict on one interface must not block independent queues or cleanup.
            problems.append(f'{iface}: {str(exc)[:160]}')
    save(not problems)
    return problems


def sync(app,force=False):
    try:
        return reconcile(app.instance_path,force)
    except Exception as exc:
        app.logger.warning('QoS sync failed: %s',type(exc).__name__)
        return False


def start(app):
    def loop():
        while True:
            with app.app_context():
                try:sync(app)
                except Exception:app.logger.exception('QoS worker')
            time.sleep(15)
    threading.Thread(target=loop,daemon=True,name='wg-qos').start()


def register(bp,admin):
    from flask import current_app
    @bp.route('/speed-limits',methods=['GET','POST'])
    @admin
    def speed_limits():
        if not session.get('admin_binding') or session.get('staff_id') or session.get('rp_id'):abort(403)
        if request.method=='POST':
            from flask_wtf.csrf import validate_csrf
            from wtforms.validators import ValidationError
            try:validate_csrf(request.form.get('csrf_token'))
            except ValidationError:abort(400)
            scope=request.form.get('scope','')
            if scope=='enabled':
                if request.form.get('on')=='1':db.session.merge(Policy(scope='enabled'))
                else:Policy.query.filter_by(scope='enabled').delete()
            elif scope=='refresh':pass
            else:
                match=re.fullmatch(r'(interface|account)-([0-9]{1,10})',scope)
                if not match:abort(400)
                device=match[1]=='interface'
                obj=db.session.get(InterfaceConfig if device else Account,int(match[2]))
                if not obj or (device and obj.node_id):abort(404)
                try:down,up=[speed(request.form[k]) for k in KEYS]
                except ValueError:abort(400)
                db.session.merge(Policy(scope=scope,down=down,up=up,fair=device and 'fair' in request.form))
            db.session.commit()
            if not sync(current_app,scope=='refresh'):
                flash('Settings saved. Check QoS status for the application error.','warning')
        params={}
        for kind in ('interface','account','customer'):
            opt,cap=directory_options(request.args,kind)
            if any(k.startswith(kind+'_') for k in request.args):
                params.update({kind+'_q':opt.search,kind+'_cap':cap,kind+'_size':opt.size,kind+'_page':opt.page})
        if request.args.get('customer_kind') in ('peer','subscription'):params['customer_kind']=request.args['customer_kind']
        return redirect(url_for('settings_page',tab='qos',**params),303)


def _policy_directories(args):
    options={kind:directory_options(args,kind) for kind in ('interface','account','customer')}
    customer_kind=args.get('customer_kind','peer')
    if customer_kind not in ('peer','subscription'):customer_kind='peer'
    params={'customer_kind':customer_kind}
    for kind,(opt,cap) in options.items():
        params.update({kind+'_q':opt.search,kind+'_cap':cap,kind+'_size':opt.size,kind+'_page':opt.page})
    pages={}
    def links(kind,meta):
        opt,cap=options[kind]
        pages[kind]=directory_links(kind,opt,cap,meta,{k:v for k,v in params.items() if not k.startswith(kind+'_') or k=='customer_kind'})
    limits={}
    if db.session.get(Policy,'enabled') is not None:limits['enabled']=True
    devices,meta=policy_page(db.session.query(InterfaceConfig.id,InterfaceConfig.name,Policy).filter(InterfaceConfig.node_id.is_(None)),
        InterfaceConfig.id,InterfaceConfig.name,Policy,'interface',*options['interface'])
    links('interface',meta)
    accounts,meta=policy_page(db.session.query(Account.id,Account.username,Account.spec,Policy),
        Account.id,Account.username,Policy,'account',*options['account'])
    links('account',meta)
    from types import SimpleNamespace
    def record(kind,row):
        if row[-1] is not None:limits[kind+'-'+str(row[0])]=row[-1]
        return SimpleNamespace(id=row[0],name=row[1]) if kind=='interface' else SimpleNamespace(id=row[0],username=row[1],spec=row[2])
    devices=[record('interface',row) for row in devices]
    accounts=[record('account',row) for row in accounts]
    # Customer rows are read-only, with the same admin inventory visibility as
    # the ordinary directories. Mutations remain in their existing editors.
    model=Peer if customer_kind=='peer' else Subscription
    query=db.session.query(model.id,model.name,model.qos_down,model.qos_up)
    query=admin_inventory_query(query,model.id,'peers' if model is Peer else 'subscriptions')
    if model is Peer:query=query.add_columns(InterfaceConfig.id,InterfaceConfig.name,InterfaceConfig.node_id).join(InterfaceConfig,InterfaceConfig.id==Peer.iface_id)
    opt,cap=options['customer']
    limited=or_(model.qos_down>0,model.qos_up>0)
    if cap=='limited':query=query.filter(limited)
    elif cap=='uncapped':query=query.filter(~limited)
    rows,meta=page_query(query,opt,columns=(model.name,),order=(model.name,model.id))
    links('customer',meta)
    customers=[]
    ids=[r[0] for r in rows]
    if model is Peer:
        owners=dict(db.session.query(Ownership.peer_id,Ownership.account_id).filter(Ownership.deleted.is_(False),Ownership.peer_id.in_(ids)).all()) if ids else {}
        shared={}
        if ids:
            for pid,down,up in db.session.query(SubscriptionPeer.peer_id,Subscription.qos_down,Subscription.qos_up).join(Subscription,Subscription.id==SubscriptionPeer.subscription_id).filter(SubscriptionPeer.peer_id.in_(ids)):
                shared.setdefault(pid,[]).append((down,up))
        scopes={'interface-'+str(r[4]) for r in rows}|{'account-'+str(a) for a in owners.values()}
        policies={p.scope:(p.down,p.up) for p in Policy.query.filter(Policy.scope.in_(scopes)).all()} if scopes else {}
        for pid,name,down,up,iid,iface,node in rows:
            ceiling=effective_ceiling((down,up),policies.get('interface-'+str(iid),(0,0)),policies.get('account-'+str(owners.get(pid)),(0,0)),*shared.get(pid,[]))
            customers.append(dict(name=name,down=down,up=up,ceiling=ceiling,location=iface,remote=bool(node),kind='peer'))
    else:
        # Count connection types without loading configurations or credentials.
        from sqlalchemy import func, case
        counts={sid:(total,remote) for sid,total,remote in db.session.query(SubscriptionPeer.subscription_id,func.count(SubscriptionPeer.id),func.sum(case((InterfaceConfig.node_id.isnot(None),1),else_=0))).join(Peer,Peer.id==SubscriptionPeer.peer_id).join(InterfaceConfig,InterfaceConfig.id==Peer.iface_id).filter(SubscriptionPeer.subscription_id.in_(ids)).group_by(SubscriptionPeer.subscription_id)} if ids else {}
        for sid,name,down,up in rows:
            total,remote=counts.get(sid,(0,0));customers.append(dict(name=name,down=down,up=up,kind='subscription',location=f'{total-remote} local / {remote} remote',remote=bool(remote),remote_only=bool(total and total==remote),empty=not total))
    return dict(devices=devices,accounts=accounts,limits=limits,pages=pages,customers=customers,customer_kind=customer_kind,params=params)


def settings_context():
    from datetime import datetime,timezone
    from flask import current_app
    from flask_login import current_user
    from pathlib import Path
    if not getattr(current_user,'is_admin',False) or not session.get('admin_binding') or session.get('rp_id') or session.get('staff_id'):
        return None
    folder=Path(current_app.instance_path)
    try:
        state=json.loads((folder/'qos-state.json').read_text())
        checked=datetime.fromtimestamp(state['checked'],timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    except (OSError,ValueError,TypeError,KeyError,OverflowError):
        state,checked={},''
    try:
        error=(folder/'qos-error.txt').read_text()[:280]
    except FileNotFoundError:
        error=''
    except OSError:
        error='QoS status could not be read.'
    state['fresh']=bool(checked and 0<=time.time()-state['checked']<=60)
    return dict(**_policy_directories(request.args),state=state,checked=checked,failure=error)
