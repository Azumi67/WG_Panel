"""Admin-session-only protection controller; remote uses existing node transport."""
import json
import fcntl
import stat
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

from flask import Blueprint, abort, jsonify, request, session, current_app
from flask_wtf.csrf import CSRFError
from flask_login import current_user
from auth import admin_required, require_api_key_or_login

bp = Blueprint('content_protection', __name__, url_prefix='/api/content-protection')
ENGINE = Path('/usr/local/lib/wgpanel-content-protection/engine.py')
ACTIONS = {'prepare','apply','confirm','rollback','disable','peers','diagnostics','import-list','doh-library-save','doh-library-refresh','doh-library-use','master-pause','master-resume','clear-paused','policy-pause','policy-resume','policy-discard'}


def _local(action, data, timeout=210, *, job=None):
    if action=='status' or os.geteuid()!=0: return _local_engine(action,data,timeout,job=job)
    from routes import adguard_setup
    try:
        fd=os.open('/run/wgpanel-adguard-setup.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            meta=os.fstat(fd)
            if meta.st_uid or meta.st_mode&0o077 or not stat.S_ISREG(meta.st_mode): raise RuntimeError('Unsafe maintenance lock')
            fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            if adguard_setup.status(include_logs=False)['state']=='running': raise RuntimeError('AdGuard maintenance in progress')
            return _local_engine(action,data,timeout,job=job)
        finally: os.close(fd)
    except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
        return {'ok':False,'version':5,'error':str(exc)[:300]}

def _local_engine(action, data, timeout=210, *, job=None):
    if not ENGINE.is_file() or not all((ENGINE.parent/x).is_file() for x in ('content_protection_peers.py','content_protection_categories.py','content_protection_adguard.py','content_protection_sources.py','engine_base.py')) or os.geteuid() != 0:
        return {'ok':action=='status','version':5,'ready':False,'devices':[], 'profiles':[],
                'reason':'Install the optional AdGuard Home protection host engine; host root is required.',
                'error':'Optional host engine is unavailable'}
    if any(p.is_symlink() or p.stat().st_uid != 0 or p.stat().st_mode & 0o022 for p in (ENGINE, ENGINE.parent, ENGINE.parent/'engine_base.py', ENGINE.parent/'content_protection_peers.py', ENGINE.parent/'content_protection_categories.py', ENGINE.parent/'content_protection_adguard.py', ENGINE.parent/'content_protection_sources.py', ENGINE.parent/'content_protection_doh.py') if p.exists()):
        return {'ok':False,'error':'Unsafe engine permissions'}
    if action!='status':
        preflight=_local('status',{})
        if preflight.get('code')=='host_busy': return preflight
        if action in ('apply','master-resume') and preflight.get('automatic_activation') is not True:
            return {'ok':False,'version':5,'error':'Update the host controller for automatic policy application'}
        if action.startswith('policy-') and preflight.get('individual_policy_control') is not True:
            return {'ok':False,'error':'Update the host controller for individual policy controls'}
        if action in ('master-pause','master-resume','clear-paused') and preflight.get('master_control') is not True:
            return {'ok':False,'error':'Update the host engine for reversible protection controls'}
        if action in ('prepare','apply') and any(isinstance(p,dict) and (p.get('restrict_doh') is True or p.get('allow_customer_override') is True) for p in (data.get('profiles') if isinstance(data.get('profiles'),list) else [])) and preflight.get('enhanced_dns') is not True:
            return {'ok':False,'error':'Update the host engine to use enhanced DNS protection'}
        if (action.startswith('doh-library-') or (action in ('prepare','apply') and any(isinstance(p,dict) and p.get('doh_revision') for p in (data.get('profiles') if isinstance(data.get('profiles'),list) else [])))) and not isinstance(preflight.get('doh_library'),dict):
            return {'ok':False,'error':'Update the host engine to manage endpoint libraries'}
        if action=='delegate-switch' and preflight.get('delegate_switch') is not True:
            return {'ok':False,'error':'Update host for delegated protection switching'}
        if action=='assign-delegated' and preflight.get('delegated_assign') is not True:
            return {'ok':False,'error':'Update the host engine to manage reseller protection'}
        if action=='assign-customer' and preflight.get('auto_assign') is not True:
            return {'ok':False,'error':'Update the host engine before assigning customer protection'}
        if action=='import-list' and ('mode' in data or str(data.get('category','')).startswith('user-')) and preflight.get('named_lists') is not True:
            return {'ok':False,'error':'Update the host engine before importing named lists or appending domains'}
        if not preflight.get('ok') or preflight.get('category_scopes') is not True:
            return {'ok':False,'error':'AdGuard Home protection host engine required before issuing a command'}
    try:
        env=os.environ.copy()
        env.pop('WGPANEL_AG_JOB',None)
        if job: env['WGPANEL_AG_JOB']=job
        proc=subprocess.run(['/usr/bin/python3',str(ENGINE),action],env=env,input=json.dumps(data),text=True,capture_output=True,timeout=timeout)
        result=json.loads(proc.stdout)
        if not isinstance(result,dict): raise ValueError('Invalid response')
        if result.get('ok') and result.get('version')!=5:
            return {'ok':False,'engine_update_required':True,'installed_version':result.get('version'),'required_version':5,'error':'AdGuard Home protection host engine update required; disable old protection before upgrading.'}
        return result
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return {'ok':False,'error':'Host response unavailable. Refresh before retrying; the watchdog handles interrupted stages.'}


def _reseller_interface_summary(node_id):
    """Admin-only inventory hint; a missing catalog must not imply exclusivity."""
    from models import InterfaceConfig
    from reseller_portal.models import Account
    from reseller_portal.interface_ownership import inventory, identity
    query = InterfaceConfig.query.filter(InterfaceConfig.node_id.is_(None)) if node_id == 'local' else InterfaceConfig.query.filter(InterfaceConfig.node_id == int(node_id))
    interfaces, owners = inventory()
    rows = Account.query.filter(Account.state != 'deleted').with_entities(Account.id, Account.spec, Account.state).all()
    grants = {aid: state == 'active' and 'manage_content_protection' in (spec or {}).get('permissions', []) and bool((spec or {}).get('panel_access')) for aid,spec,state in rows}
    result = {}
    for iface in query.all():
        name = identity(iface)[1]
        assigned = owners[identity(iface)]
        result[name] = {'assigned': len(assigned), 'delegated': sum(bool(grants.get(aid)) for aid in assigned),
                        'conflict': len(assigned) > 1, 'owner': next(iter(assigned.values())) if len(assigned)==1 else None}

    return result


def _target(action,data,node_id=None, *, operation_id=None):
    if session.get('rp_id'): abort(403)
    from panel_core import adguard_operations as ops
    host = str(node_id) if node_id is not None else request.args.get('node','local')
    if not ops.HOST.fullmatch(host): abort(400)
    if action in ('status','peers','diagnostics'):
        return _target_inner(action,data,host)
    try:
        path=ops.directory(current_app.instance_path)
        with ops.lock(path,'host-'+host+'.lock',nonblocking=True):
            active=ops.latest(current_app.instance_path,host)
            if active and active['state'] in ops.ACTIVE and active['id']!=operation_id:
                return jsonify(ok=False,error='Protection operation pending. Check its status before trying again.'),409
            return _target_inner(action,data,host,job=operation_id)
    except ops.Busy as exc:
        return jsonify(ok=False,error=str(exc)),409


def _target_inner(action,data,node_id=None,*,job=None):
    if session.get('rp_id'): abort(403)
    node_id=str(node_id) if node_id is not None else request.args.get('node','local')
    from models import db
    # Authentication has completed; no database transaction should span host I/O.
    if node_id=='local':
        db.session.remove()
        result=_local(action,data,job=job) if job else _local(action,data)
    else:
        if not node_id.isascii() or not node_id.isdecimal() or len(node_id)>10: abort(400)
        ext=current_app.extensions['content_protection_nodes']
        node=ext['model'].query.filter_by(id=int(node_id),enabled=True).first()
        if not node: abort(404)
        
        if urlsplit(node.base_url).scheme!='https':
            return jsonify(ok=False,error='Content protection requires a verified HTTPS node URL.'),409
        db.session.expunge(node)
        db.session.remove()
        try:
            if action!='status':
                info=ext['get'](node,'/api/content-protection/status',timeout=20)
                if action in ('apply','master-resume') and (not isinstance(info,dict) or info.get('automatic_activation') is not True):
                    return jsonify(ok=False,error='Update the node controller for automatic policy application.'),409
                if action.startswith('policy-') and (not isinstance(info,dict) or info.get('individual_policy_control') is not True):
                    return jsonify(ok=False,error='Update the node controller for individual policy controls.'),409
                if action in ('master-pause','master-resume','clear-paused') and (not isinstance(info,dict) or info.get('master_control') is not True):
                    return jsonify(ok=False,error='Update the node engine for reversible protection controls.'),409
                if isinstance(info,dict) and action=='import-list' and ('mode' in data or str(data.get('category','')).startswith('user-')) and info.get('named_lists') is not True:
                    return jsonify(ok=False,error='Update the node engine before importing named lists or appending domains.'),409
                if action in ('prepare','apply') and any(isinstance(p,dict) and (p.get('restrict_doh') is True or p.get('allow_customer_override') is True) for p in (data.get('profiles') if isinstance(data.get('profiles'),list) else [])) and (not isinstance(info,dict) or info.get('enhanced_dns') is not True):
                    return jsonify(ok=False,error='Update the node engine to use enhanced DNS protection.'),409
                if (action.startswith('doh-library-') or (action in ('prepare','apply') and any(isinstance(p,dict) and p.get('doh_revision') for p in (data.get('profiles') if isinstance(data.get('profiles'),list) else [])))) and (not isinstance(info,dict) or not isinstance(info.get('doh_library'),dict)):
                    return jsonify(ok=False,error='Update the node engine to manage endpoint libraries.'),409
                if action=='assign-customer' and (not isinstance(info,dict) or info.get('auto_assign') is not True):
                    return jsonify(ok=False,error='Update the node engine before assigning customer protection.'),409
                if not isinstance(info,dict) or info.get('version')!=5 or info.get('category_scopes') is not True:
                    raise ValueError('AdGuard Home protection engine required before mutation')
            path='/api/content-protection/'+action
            result=ext['get'](node,path,timeout=20) if action=='status' else ext['post'](node,path,data,timeout=220)
            if not isinstance(result,dict):
                raise ValueError('AdGuard Home protection engine unavailable')
            if result.get('version')!=5:
                result={'ok':False,'engine_update_required':True,'installed_version':result.get('version'),'required_version':5,'error':'Node protection engine requires an update.'}
        except Exception:
            current_app.logger.warning('Content protection node %s action %s unavailable',node.id,action)
            return jsonify(ok=False,error='Node unreachable, rejected the request, or requires the AdGuard Home protection agent/engine. Refresh node status before retrying.'),502
    if action=='peers' and result.get('ok') and isinstance(result.get('peers'),list):
        try:
            from models import Peer, InterfaceConfig, SubscriptionPeer, Subscription
            from routes.adguard_customer_catalog import customer_catalog
            iface=str(data.get('interface',''))
            query=Peer.query.join(InterfaceConfig,Peer.iface_id==InterfaceConfig.id)
            if node_id=='local':
                query=query.filter(InterfaceConfig.node_id.is_(None),InterfaceConfig.name==iface)
            else:
                query=query.filter(InterfaceConfig.node_id==int(node_id),InterfaceConfig.name.in_((iface,f'n{node_id}:{iface}')))
            query=query.outerjoin(SubscriptionPeer,SubscriptionPeer.peer_id==Peer.id).outerjoin(Subscription,Subscription.id==SubscriptionPeer.subscription_id)
            
            rows=query.with_entities(Peer.public_key,Peer.name,Peer.address,Subscription.id,Subscription.name).order_by(Peer.id,Subscription.id)
            keys=[p['public_key'] for p in result['peers'] if p.get('interface')==iface]
            live=rows.filter(Peer.public_key.in_(keys)).limit(8193).all() if keys else []
            saved=rows.filter(~Peer.public_key.in_(keys)).limit(2049).all()
            result.update(customer_catalog(live[:8192]+saved[:2048],result['peers'],iface))
            result['catalog_truncated']=len(live)>8192 or len(saved)>2048
        except Exception:
            result['catalog_error']='Saved customer names unavailable. Search eligible peers by tunnel IP or public key.'
            current_app.logger.warning('AdGuard customer catalog unavailable; runtime identities retained',exc_info=True)
    if action in ('status', 'apply', 'confirm', 'rollback', 'disable','master-pause','master-resume','clear-paused','policy-pause','policy-resume','policy-discard') and result.get('ok'):
        try:
            result['reseller_interfaces'] = _reseller_interface_summary(node_id)
        except Exception:
            result['reseller_interfaces'] = None
            current_app.logger.warning('AdGuard reseller interface catalog unavailable', exc_info=True)
    if action=='status' and node_id=='local' and result.get('ok'):
        from routes.adguard_controller_revision import compare_controller
        result['controller_package_state']=compare_controller(installed=ENGINE.parent)
    if action=='status':
        from reseller_portal.worker_compat import status as worker_status
        result['provision_worker']=worker_status(current_app.instance_path)
    if action!='status':
        current_app.logger.info('Content protection %s on %s: %s',action,node_id,'success' if result.get('ok') else 'failed')
    return jsonify(result),200 if result.get('ok') else 409


@bp.route('/setup',methods=['GET','POST'])
def setup():
    if not current_user.is_authenticated: return jsonify(ok=False,error='Administrator session expired. Sign in again.'),401
    if session.get('rp_id') or not (getattr(current_user,'is_admin',False) or getattr(current_user,'is_superuser',False)): return jsonify(ok=False,error='Administrator access required.'),403
    if request.args.get('node','local')!='local': return jsonify(ok=False,error='Install on remote nodes using their host terminal.'),409
    from routes import adguard_setup
    if os.geteuid()!=0: return jsonify(ok=False,error='Host root is required for panel installation.'),409
    try:
        if request.method=='POST':
            try: current_app.extensions['csrf'].protect()
            except CSRFError: return jsonify(ok=False,error='CSRF verification failed. Reload the page and retry.'),400
            if request.content_length is None or request.content_length>1024: return jsonify(ok=False,error='Invalid request size.'),413
            body=request.get_json(silent=True)
            if not isinstance(body,dict) or set(body)-{'confirm','operation'} or body.get('confirm') is not True or body.get('operation','install') not in ('install','uninstall'): return jsonify(ok=False,error='Explicit maintenance approval required.'),400
            operation=body.get('operation','install')
            current_app.logger.info('Administrator requested local AdGuard %s',operation)
            result=adguard_setup.start(operation)
        else: result=adguard_setup.describe()
        return jsonify(result)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        return jsonify(ok=False,error=str(e)[:500]),409


@bp.route('/worker-maintenance', methods=['GET', 'POST'])
@admin_required
def worker_maintenance():
    if session.get('rp_id'): abort(403)
    from reseller_portal.worker_compat import status as worker_status
    if request.method == 'GET':
        try:
            after = float(request.args['after']) if 'after' in request.args else None
            if after is not None and not (0 < after < 1e11): raise ValueError()
        except (ValueError, OverflowError):
            return jsonify(ok=False, error='Invalid verification timestamp.'), 400
        response = jsonify(ok=True, worker=worker_status(current_app.instance_path, not_before=after))
        response.headers['Cache-Control'] = 'no-store'
        return response
    try:
        current_app.extensions['csrf'].protect()
    except CSRFError:
        return jsonify(ok=False, error='CSRF verification failed. Reload the page.'), 400
    body = request.get_json(silent=True) if request.content_length is not None and request.content_length <= 256 else None
    if not isinstance(body, dict) or set(body) != {'confirm'} or body['confirm'] is not True:
        return jsonify(ok=False, error='Explicit worker restart approval required.'), 400
    try:
        from models import db
        from reseller_portal.models import ProvisionJob
        from reseller_portal.provision_queue import recovery_scope
        from scripts import deployment
        from routes.adguard_worker_maintenance import restart
        if db.engine.dialect.name != 'postgresql':
            return jsonify(ok=False, error='PostgreSQL coordination is required for this operation.'), 409
        root = Path(__file__).resolve().parents[1]
        def pending_count():
            try:
                return ProvisionJob.query.filter(ProvisionJob.state.in_(('queued', 'running'))).count()
            finally:
                db.session.rollback()
        current_app.logger.warning('Administrator requested provisioning worker compatibility repair')
        result = restart(root, current_app.instance_path, deploy=deployment,
                         recovery_scope=recovery_scope, pending_count=pending_count,
                         compat_status=worker_status)
        return jsonify(ok=True, **result)
    except (OSError, RuntimeError, subprocess.SubprocessError, TimeoutError) as exc:
        current_app.logger.warning('Provisioning maintenance did not complete: %s', type(exc).__name__)
        return jsonify(ok=False, error='Worker maintenance did not complete. ' + (str(exc)[:250] if isinstance(exc, RuntimeError) else 'Check active operations and systemd service status before retrying.')), 409


@bp.get('/targets')
@admin_required
def targets():
    if session.get('rp_id'): abort(403)
    model=current_app.extensions['content_protection_nodes']['model']
    return jsonify(ok=True,targets=[{'id':'local','name':'Local server','secure':True,'enabled':True,'panel_setup':True}]+[
        {'id':str(n.id),'name':n.name,'secure':urlsplit(n.base_url or '').scheme=='https','enabled':bool(n.enabled),'panel_setup':False}
        for n in model.query.order_by(model.id).all()])


@bp.get('/status')
@admin_required
def status():
    return _target('status',{})


@bp.route('/operations', methods=['GET','POST'])
@admin_required
def protection_operations():
    from panel_core import adguard_operations as ops
    from models import db, AdminAccount
    from reseller_portal.worker_supervision import component_status
    from reseller_portal.worker_compat import status as compatible_worker
    def operation_worker():
        worker=component_status(current_app.instance_path,'adguard-operations')
        compatibility=compatible_worker(current_app.instance_path)
        if not compatibility['ready']:
            worker.update(state='stale',label=compatibility['reason'])
        return worker
    if request.method=='GET':
        host=request.args.get('node')
        jid=request.args.get('id')
        if (host is not None and not ops.HOST.fullmatch(host)) or (jid is not None and not ops.ID.fullmatch(jid)):
            abort(400)
        result=ops.latest(current_app.instance_path,host,jid)
        if result and result['host']=='local' and result['state']=='running' and result['stage']=='host':
            phases={'lists':'Checking blocklist files','merge':'Merging lists and removing duplicates',
                    'memory':'Checking available memory','validate':'Validating AdGuard settings',
                    'activate':'Starting the selected resolvers','verify':'Verifying DNS and filtering'}
            try:
                progress=json.loads(Path('/var/lib/wgpanel-content-protection/progress.json').read_text())
                if progress['id']==result['id'] and progress['stage'] in phases:
                    result['phase']=progress['stage']
                    result['message']=phases[progress['stage']]
            except (OSError,ValueError,TypeError,KeyError):
                pass
        worker=operation_worker()
        return jsonify(ok=True,operation=result,worker=worker),200,{'Cache-Control':'private, no-store'}
    current_app.extensions['csrf'].protect()
    if request.content_length is None or request.content_length>69632: abort(413)
    body=request.get_json(silent=True)
    if not isinstance(body,dict) or set(body)!={'id','host','action','payload'} or any(not isinstance(body[k],str) for k in ('id','host','action')):
        abort(400)
    if not ops.HOST.fullmatch(body['host']): abort(400)
    try:
        actor=ops.actor_snapshot(AdminAccount.query.first(),current_app,session)
        target=ops.target_identity(body['host'])
        db.session.remove()
        # Do not silently accept new work if the upgraded provision worker is absent.
        worker=operation_worker()
        if worker['state']!='ready':
            return jsonify(ok=False,error='Protection worker unavailable. Update or restart the provisioning worker and check status.'),503
        operation=ops.submit(current_app.instance_path,body['id'],body['host'],body['action'],body['payload'],actor,target)
        return jsonify(ok=True,operation=operation),202,{'Cache-Control':'private, no-store'}
    except ops.Busy as exc:
        return jsonify(ok=False,error=str(exc)),409
    except ValueError as exc:
        return jsonify(ok=False,error=str(exc)),400


@bp.post('/<action>')
@admin_required
def change(action):
    if session.get('rp_id'): abort(403)
    if action not in ACTIONS: abort(404)
    current_app.extensions['csrf'].protect()
    if request.content_length is None or request.content_length>(20*1024*1024 if action=='import-list' else 65536): abort(413)
    data=request.get_json(silent=True)
    if not isinstance(data,dict): return jsonify(ok=False,error='JSON object required'),400
    return _target(action,data)


def _customer_items(args):
    """Return only public runtime identifiers for an explicit saved peer/client.
    No deployment, reseller access, private key or subscription token.
    """
    if session.get('rp_id'): abort(403)
    from models import db, Peer, Subscription
    kind=args.get('kind')
    try: ident=int(args.get('id') or 0)
    except (ValueError,TypeError): abort(400)
    if kind not in ('peer','subscription'): abort(400)
    if kind=='peer' and not ident:
        import re
        from models import InterfaceConfig
        key=args.get('key','')
        try: node=int(args.get('node') or 0)
        except (ValueError,TypeError): abort(400)
        if not node or node<1 or not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9+/]{43}=',key): abort(400)
        rows=[Peer.query.join(InterfaceConfig,Peer.iface_id==InterfaceConfig.id).filter(Peer.public_key==key,InterfaceConfig.node_id==node).first() or abort(404)]
    elif not ident or ident<1: abort(400)
    elif kind=='peer':
        rows=[db.session.get(Peer,ident) or abort(404)]
    else:
        sub=db.session.get(Subscription,ident) or abort(404)
        rows=[link.peer for link in sub.links if link.peer]
    if len(rows)>128: abort(400,description='Customer has more than 128 configurations')
    items=[]
    for peer in rows:
        iface=peer.iface
        if not iface: continue
        host=str(iface.node_id) if iface.node_id else 'local'
        name=iface.name.split(':',1)[-1] if iface.node_id else iface.name
        items.append({'node':host,'interface':name,'public_key':peer.public_key,'label':peer.name})
    return items


def assign_saved_customer(items,preset,categories):
    """Called only after the customer database transaction committed.
    Host actions are individually journaled; multi-host results are explicit.
    """
    if session.get('rp_id'): abort(403)
    if preset not in ('inherit','security','family','custom') or not isinstance(categories,list) or len(categories)>18 or any(not isinstance(x,str) or len(x)>45 for x in categories) or (preset=='custom' and not categories) or (preset!='custom' and categories):
        return {'ok':False,'error':'Invalid protection selection; customer saved without a new assignment','hosts':[]}
    groups={}
    for item in items:
        groups.setdefault(item['node'],[]).append({'interface':item['interface'],'public_key':item['public_key']})
    if not groups: return {'ok':False,'error':'Customer has no saved tunnel configurations','hosts':[]}
    results=[]
    for node,peers in groups.items():
        try:
            response,_code=_target('assign-customer',{'preset':preset,'categories':categories,'peers':peers},node)
            result=response.get_json() or {}
            ok=result.get('ok') is True and result.get('assignment') in ('applied','unchanged') and (not result.get('profiles') or result.get('observed') is True)
            results.append({'node':node,'ok':ok,'assignment':result.get('assignment'),'error':None if ok else result.get('error','Host did not confirm assignment')})
        except Exception:
            current_app.logger.exception('Customer protection request failed on node %s',node)
            results.append({'node':node,'ok':False,'error':'Host response unavailable; check existing protection before retrying'})
    return {'ok':all(x['ok'] for x in results),'hosts':results,'client_verified':False}


@bp.route('/customer-policy',methods=['GET','POST'])
@admin_required
def customer_policy():
    if session.get('rp_id'): abort(403)
    if request.method=='POST':
        current_app.extensions['csrf'].protect()
        if request.content_length is None or request.content_length>16384: abort(413)
        data=request.get_json(silent=True)
        if not isinstance(data,dict): abort(400)
        if data.get('kind') == 'bulk':
            ids = data.get('ids')
            if not isinstance(ids, list) or not 1 <= len(ids) <= 128 or any(type(i) is not int or i < 1 for i in ids) or len(set(ids)) != len(ids):
                abort(400, description='Select 1–128 distinct saved peers.')
            items = [item for ident in ids for item in _customer_items({'kind':'peer','id':ident})]
            if len(items) != len(ids):
                return jsonify(ok=False,error='A saved peer no longer has a tunnel interface.',hosts=[]),409
        else:
            items = _customer_items(data)
        from routes.adguard_policy_definitions import creation_selection
        try:
            preset, categories = creation_selection(items, data)
        except ValueError as exc:
            return jsonify(ok=False,error=str(exc),hosts=[]),409
        result=assign_saved_customer(items,preset,categories)
        return jsonify(result),200 if result['ok'] else 409
    items=_customer_items(request.args)
    hosts={}; rows=[]
    for item in items:
        node=item['node']
        if node not in hosts:
            try:
                resp,_=_target('status',{},node); hosts[node]=resp.get_json() or {}
            except Exception: hosts[node]={}
        info=hosts[node]; profiles=info.get('profiles',[])
        p=next((x for x in profiles if x.get('scope')=='peer' and any(y['interface']==item['interface'] and y['public_key']==item['public_key'] for y in x.get('peers',[]))),None) or next((x for x in profiles if x.get('scope')=='interface' and item['interface'] in x['interfaces']),None)
        rows.append({'node':node,'interface':item['interface'],'preset':p['preset'] if p else None,'scope':p['scope'] if p else None,'categories':p.get('categories',[]) if p else [],'enhanced':bool(p and p.get('restrict_doh') and p.get('restrict_dot')),'active':bool(info.get('observed') and not info.get('pending_until') and p),'available':bool(info.get('ok') and info.get('auto_assign'))})
    return jsonify(ok=True,items=rows)



@bp.get('/bot-status')
@require_api_key_or_login
def bot_status():
    if session.get('rp_id'): abort(403)
    info=_local('status',{},timeout=15)
    profiles=info.get('profiles',[])
    outdated=bool(info.get('engine_update_required') or (info.get('ready') and not all(info.get(k) is True for k in ('master_control','delegated_assign','delegated_interface_overrides','delegated_custom_builtin'))))
    from reseller_portal.worker_compat import status as worker_status
    worker=worker_status(current_app.instance_path)
    return jsonify(ok=bool(info.get('ok')),ready=bool(info.get('ready')),active=bool(info.get('observed')),pending=bool(info.get('pending_until')),policies=len(profiles),engine_update_required=outdated,master_control=info.get('master_control') is True,master_enabled=info.get('master_enabled'),paused_policies=len(info.get('paused_profiles') or []),worker_ready=bool(worker.get('ready')))


from routes.adguard_policy_definitions import register as _register_policy_definitions
_register_policy_definitions(bp)
