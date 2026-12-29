"""Narrow reseller-only AdGuard delegation. Never expose the host controller API.

Ownership is resolved from the current database, not the browser. The host
engine independently refuses changes to administrator and other owners' rules.
"""
from collections import defaultdict
from contextlib import contextmanager
from contextvars import ContextVar
import re
from urllib.parse import urlsplit
from flask import abort, current_app, g, request, session, render_template
from models import db, Peer, InterfaceConfig
from .models import Account, Ownership
from . import service as s, management as m

GRANT = 'manage_content_protection'
PRESETS = ('security', 'family', 'inherit', 'custom')
CUSTOM_GRANT = 'manage_custom_content_protection'
BUILTIN_LISTS = {'adult':'Adult content','malware':'Malware','phishing':'Phishing','gambling':'Gambling','social':'Social networks','ads':'Ads and trackers'}


def customer_groups(account, section, ident, selection=None, *, allow_empty=False):
    permissions = account.spec.get('permissions', [])
    allowed_interfaces = account.spec.get('interfaces', [])
    if section == 'interfaces':
        if ident not in allowed_interfaces or not any(k in permissions for k in ('peers', 'subscriptions')):
            abort(403)
        query = (db.session.query(Ownership, Peer).join(Peer, Peer.id == Ownership.peer_id)
                 .filter(Ownership.account_id == account.id, Ownership.deleted.is_(False), Peer.iface_id == ident))
        if selection is not None:
            query = query.filter(Peer.id.in_(selection))
        rows = query.order_by(Peer.id).limit(129).all()
        if len(rows) > 128:
            raise ValueError('This interface has more than 128 configurations. Manage individual customers instead.')
        peers = []
        verified_subs = {}
        for ownership, peer in rows:
            if ownership.subscription_id:
                if 'subscriptions' not in permissions:
                    continue
                sid = ownership.subscription_id
                if sid not in verified_subs:
                    try:
                        _, children = m.target(account, 'subscriptions', sid)
                        verified_subs[sid] = {x.id for x in children}
                    except ValueError:
                        verified_subs[sid] = set()
                if peer.id not in verified_subs[sid]:
                    continue
            elif 'peers' not in permissions:
                continue
            peers.append(peer)
        if selection is not None and {x.id for x in peers} != set(selection):
            raise ValueError('A selected configuration is no longer available. Refresh before retrying.')
    else:
        if section not in ('peers', 'subscriptions') or section not in permissions:
            abort(403)
        if selection is not None:
            abort(400)
        try:
            _, peers = m.target(account, section, ident)
        except ValueError:
            abort(404)
    if not peers and section=='interfaces' and allow_empty and selection is None:
        return {}
    if not peers or len(peers) > 128:
        raise ValueError('Select 1–128 saved configurations in your workspace.')
    from .interface_ownership import conflicts
    conflicted = bool(conflicts([peer.iface_id for peer in peers], account.id))
    if conflicted:
        raise ValueError('Interface ownership conflict. Ask the administrator to resolve duplicate reseller assignments before changing protection.')
    groups = defaultdict(list)
    for peer in peers:
        iface = peer.iface
        if not iface or iface.id not in allowed_interfaces:
            raise ValueError('An assigned interface is unavailable. Contact the administrator.')
        node = iface.node_id or None
        groups[node].append({'interface': iface.name.split(':', 1)[-1] if node else iface.name,
                             'public_key': peer.public_key, 'label': peer.name, 'configuration_id': peer.id, 'interface_id': iface.id})
    if len(groups) > 4:
        raise ValueError('Protection management supports at most four servers per customer.')
    return groups


_split_host_reads = ContextVar('adguard_split_host_reads', default=False)
_locked_host_io = ContextVar('adguard_locked_host_io', default=False)


@contextmanager
def locked_host_io():
    token = _locked_host_io.set(True)
    try:
        yield
    finally:
        _locked_host_io.reset(token)


def protect_host_transaction():
    # Preserve the existing account row lock for authorization-changing writes.
    # A transaction-local bound covers the 220s remote request timeout only.
    if _locked_host_io.get() and db.engine.dialect.name == 'postgresql':
        from sqlalchemy import text
        db.session.execute(text("SET LOCAL idle_in_transaction_session_timeout = '250s'"))


@contextmanager
def split_host_reads():
    """Only for read-only preflight / host I/O inside existing advisory locks."""
    token = _split_host_reads.set(True)
    try:
        yield
    finally:
        _split_host_reads.reset(token)


def release_host_reads():
    if not _split_host_reads.get():
        return
    active = db.session()
    if active.new or active.deleted or any(active.is_modified(x, include_collections=True) for x in active.dirty):
        raise RuntimeError('Refusing to release uncommitted AdGuard data.')
    active.expunge_all()
    db.session.rollback()
    db.session.remove()


def transport(node_id):
    from routes.content_protection import _local
    from panel_core import adguard_operations as ops
    host = str(node_id) if node_id else 'local'
    if node_id:
        ext = current_app.extensions['content_protection_nodes']
        node = ext['model'].query.filter_by(id=node_id, enabled=True).first()
        if not node or urlsplit(node.base_url or '').scheme != 'https':
            raise ValueError('Node requires verified HTTPS.')
        label = node.name
        # The transport uses only these already loaded scalar columns.
        db.session.expunge(node)
        def invoke(action,payload):
            path = '/api/content-protection/' + action
            return ext['get'](node, path, timeout=15) if action == 'status' else ext['post'](node, path, payload, timeout=220)
    else:
        label = 'Local server'
        def invoke(action,payload):
            return _local(action,payload,timeout=15 if action=='status' else 210)
    def call(action,payload):
        release_host_reads()
        protect_host_transaction()
        if action in ('status','diagnostics'):
            return invoke(action,payload)
        path=ops.directory(current_app.instance_path)
        with ops.lock(path,'host-'+host+'.lock',nonblocking=True):
            active=ops.latest(current_app.instance_path,host)
            if active and active['state'] in ops.ACTIVE:
                raise ValueError('An administrator protection operation is pending.')
            return invoke(action,payload)
    return label,call


def describe(info, item, owner):
    iface, key = item['interface'], item['public_key']
    profiles = info.get('profiles', [])
    whole = next((p for p in profiles if p['scope'] == 'interface' and iface in p['interfaces']), None)
    peer = next((p for p in profiles if p['scope'] == 'peer' and any(x['interface'] == iface and x['public_key'] == key for x in p['peers'])), None)
    available = bool(info.get('master_enabled') is not False and owner not in info.get('paused_delegates',[]) and info.get('ok') and info.get('ready') and info.get('delegated_assign') is True and not info.get('pending_until') and (not profiles or info.get('observed')))
    delegated = bool(peer and info.get('delegated_owners', {}).get(iface+'|'+key) == owner)
    overridable = bool(whole and whole.get('allow_customer_override') and info.get('delegated_interface_overrides') is True)
    allowed = available and (not whole or overridable) and (not peer or delegated)
    profile = peer or whole
    label = ('Host unavailable or engine upgrade required' if not available else
             'Administrator-managed' if (whole and not overridable) or (peer and not delegated) else
             'Your protection override' if delegated else 'Inherited default · override permitted' if whole else 'No assigned protection')
    return dict(label=item['label'], interface=iface, status=label, preset=profile['preset'] if profile else None, can_manage=allowed, configuration_id=item.get('configuration_id'), inherited=bool(whole), mandatory=bool(whole and not overridable), restrict_dot=bool(profile and profile.get('restrict_dot')), restrict_doh=bool(profile and profile.get('restrict_doh')))


def installed_builtin(info):
    if info.get('delegated_custom_builtin') is not True:
        return set()
    return {c['id'] for c in info.get('category_catalog',[]) if c.get('available') and c.get('id') in BUILTIN_LISTS}


def inspect_groups(groups, owner):
    rows = []
    common = set(BUILTIN_LISTS)
    for node, items in groups.items():
        try:
            _, call = transport(node)
            info = call('status', {})
            rows.extend(describe(info, item, owner) for item in items)
            common &= installed_builtin(info)
        except Exception:
            common.clear()
            rows.extend(dict(label=i['label'], interface=i['interface'], status='Host unavailable', preset=None, can_manage=False, configuration_id=i.get('configuration_id')) for i in items)
    return rows, [{'id':k,'label':v} for k,v in BUILTIN_LISTS.items() if k in common]


def apply_groups(groups, owner, preset, categories=()):
    
    checked = []
    for node, items in groups.items():
        try:
            label, call = transport(node)
            info = call('status', {})
            if not all(describe(info, item, owner)['can_manage'] for item in items):
                return {'ok': False, 'error': 'A configuration is administrator-managed, unavailable, or requires an engine update. No change was started.', 'hosts': []}
            if preset=='custom' and not set(categories)<=installed_builtin(info):
                return {'ok':False,'error':'Selected built-in filter lists must be installed on every server with a compatible engine. No change was started.','hosts':[]}
            checked.append((label, call, items))
        except Exception:
            return {'ok': False, 'error': 'A server could not be verified. No change was started.', 'hosts': []}
    results = []
    for label, call, items in checked:
        try:
            result = call('assign-delegated', {'delegate_owner': owner, 'preset': preset, 'categories': list(categories), 'peers': [{k: p[k] for k in ('interface','public_key')} for p in items]})
            ok = bool(result.get('ok') and result.get('delegated_assign') is True and result.get('assignment') in ('applied','unchanged') and (not result.get('profiles') or result.get('observed') is True))
            results.append({'label': label, 'ok': ok, 'status': 'Not confirmed; contact administrator' if not ok else 'Confirmed'})
        except Exception:
            current_app.logger.warning('Delegated AdGuard host response unavailable', exc_info=True)
            results.append({'label': label, 'ok': False, 'status': 'Response unavailable; refresh first'})
        if not results[-1]['ok']:
            results.extend({'label': later[0], 'ok': False, 'status': 'Not attempted'} for later in checked[len(results):])
            break
    return {'ok': all(r['ok'] for r in results), 'hosts': results, 'client_verified': False}


def scoped_dns_probe(groups, configuration_id, domain):
    for node, items in groups.items():
        item = next((x for x in items if x['configuration_id'] == configuration_id), None)
        if item is None:
            continue
        _, call = transport(node)
        info = call('status', {})
        if not info.get('observed') or info.get('pending_until'):
            raise ValueError('No confirmed running protection on this host.')
        profiles = info.get('profiles', [])
        iface, key = item['interface'], item['public_key']
        peer = next((x for x in profiles if x['scope']=='peer' and any(y['interface']==iface and y['public_key']==key for y in x['peers'])), None)
        whole = next((x for x in profiles if x['scope']=='interface' and iface in x['interfaces']), None)
        profile = peer or whole
        if not profile:
            raise ValueError('No active protection profile for this configuration.')
        result = call('diagnostics', {'profile': profile['name'], 'domain': domain})
        probe = result.get('probe') or {}
        if not result.get('ok') or probe.get('domain') != domain or probe.get('profile') != profile['name']:
            raise ValueError('The resolver test could not be confirmed. Refresh and retry.')
        
        return {'domain':domain, 'result':probe.get('result'), 'rcode':probe.get('rcode'), 'answers':probe.get('answers'), 'client_verified':False}
    raise ValueError('The selected configuration is unavailable in your workspace.')


def creation_protection(account, options):
    preset = options.get('rp_protection_preset') or 'inherit'
    raw = options.get('rp_protection_categories') or ''
    if not isinstance(preset,str) or preset not in (*PRESETS,'off') or not isinstance(raw,str) or len(raw)>128:
        raise ValueError('Invalid customer protection selection.')
    categories = [x for x in raw.split(',') if x]
    if len(categories)!=len(set(categories)) or any(x not in BUILTIN_LISTS for x in categories) or (preset=='custom')!=bool(categories):
        raise ValueError('Invalid customer protection filter lists.')
    if preset in ('inherit','off'):
        return None
    grants=account.spec.get('permissions',[])
    if GRANT not in grants or account.spec.get('content_protection','none')!='none' or (preset=='custom' and CUSTOM_GRANT not in grants):
        raise ValueError('Customer protection is not permitted by your current account or plan.')
    return preset,categories


def default_key(account_id, interface_id):
    return f'reseller_adguard_default:{account_id}:{interface_id}'


def get_default(account, iface):
    value=s.setting(default_key(account.id,iface.id)) or {}
    if not isinstance(value,dict) or value.get('public_key')!=iface.public_key or value.get('name')!=iface.name or value.get('node_id')!=iface.node_id:
        return None
    return creation_protection(account,{'rp_protection_preset':value.get('preset'),'rp_protection_categories':','.join(value.get('categories',[]))})


def resolve_creation_protection(account, options, interface_ids):
    explicit=creation_protection(account,options)
    if options.get('rp_protection_preset')=='off':
        return {}
    if explicit:
        return {int(i):explicit for i in interface_ids}
    if GRANT not in account.spec.get('permissions',[]) or account.spec.get('content_protection','none')!='none':
        return {}
    resolved={}
    for iid in set(interface_ids):
        iface=db.session.get(InterfaceConfig,iid)
        if iface and iid in account.spec.get('interfaces',[]):
            value=get_default(account,iface)
            if value:resolved[iid]=value
    return resolved


def preflight_creation(account, selections, count):
    """Reject known incompatible delegated protection before creating a customer.
    This is not an atomic firewall guarantee; the post-create checks still run.
    """
    from .interface_ownership import ensure_available, identity
    if count*len(selections)>128:
        raise ValueError('Selected protection exceeds 128 configurations. Reduce the batch size.')
    ensure_available(list(selections),account.id)
    checked={}
    for iid,(preset,categories) in selections.items():
        iface=db.session.get(InterfaceConfig,iid)
        if not iface or iid not in account.spec.get('interfaces',[]):raise ValueError('Protection interface no longer available.')
        node=iface.node_id or None
        if node not in checked:
            if len(checked)>=4:raise ValueError('Protection supports at most four servers per operation.')
            _,call=transport(node);checked[node]=call('status',{})
        info=checked[node];profiles=info.get('profiles',[])
        if info.get('master_enabled') is False or str(account.id) in info.get('paused_delegates',[]) or not info.get('ok') or not info.get('ready') or info.get('delegated_assign') is not True or info.get('pending_until') or (profiles and not info.get('observed')):
            raise ValueError('AdGuard is unavailable or awaiting confirmation. Ask the administrator to check the engine first.')
        name=identity(iface)[1]
        if any(p.get('scope')=='interface' and name in p.get('interfaces',[]) and not (p.get('allow_customer_override') and info.get('delegated_interface_overrides') is True) for p in profiles):
            raise ValueError('Administrator protection is mandatory on this interface. Use No reseller override or ask the administrator.')
        if preset=='custom' and not set(categories)<=installed_builtin(info):
            raise ValueError('Selected Custom lists are not installed on every target server.')


def apply_created_protection(account, result, selections, definition_ref=None):
    groups=defaultdict(lambda:defaultdict(list))
    for ident in result['ids']:
        for node, items in customer_groups(account,result['section'],ident).items():
            for item in items:
                selection=selections.get(item['interface_id'])
                if selection:
                    preset,categories=selection
                    groups[(preset,tuple(categories))][node].append(item)
    if not groups or sum(len(items) for by_host in groups.values() for items in by_host.values())>128 or any(len(by_host)>4 for by_host in groups.values()):
        raise ValueError('Protection assignment exceeds the supported batch scope or targets are missing.')
    
    for (preset,categories),by_host in groups.items():
        for node,items in by_host.items():
            _,call=transport(node); info=call('status',{})
            if not all(describe(info,item,str(account.id))['can_manage'] for item in items) or (preset=='custom' and not set(categories)<=installed_builtin(info)):
                return {'ok':False,'hosts':[]}
    outcomes=[]
    for (preset,categories),by_host in groups.items():
        outcome=apply_groups(by_host,str(account.id),preset,categories)
        outcomes.extend(outcome.get('hosts',[]))
        if not outcome.get('ok'):return {'ok':False,'hosts':outcomes}
    from .adguard_membership import remember
    for by_host in groups.values():
        remember(account, by_host, definition_ref)
    return {'ok':True,'hosts':outcomes}


def default_interface(account, ident):
    from .interface_ownership import ensure_available
    if ident not in account.spec.get('interfaces',[]) or not any(k in account.spec.get('permissions',[]) for k in ('peers','subscriptions')):
        abort(403)
    ensure_available([ident],account.id)
    iface=db.session.get(InterfaceConfig,ident)
    if not iface:abort(404)
    return iface


def save_default(account, ident, options, *, validate_only=False):
    iface=default_interface(account,ident)
    selection=creation_protection(account,options)
    if selection is None:
        if not validate_only: s.put(default_key(account.id,ident),{})
        return None
    preset,categories=selection
    _,call=transport(iface.node_id or None);info=call('status',{})
    name=iface.name.split(':',1)[-1] if iface.node_id else iface.name
    if not info.get('ok') or not info.get('ready') or not info.get('delegated_assign') or info.get('pending_until') or (info.get('profiles') and not info.get('observed')) or not any(x.get('name')==name for x in info.get('devices',[])):
        raise ValueError('Interface protection is not ready. Ask the administrator to check the host.')
    whole=next((x for x in info.get('profiles',[]) if x.get('scope')=='interface' and name in x.get('interfaces',[])),None)
    if whole and not (whole.get('allow_customer_override') and info.get('delegated_interface_overrides')):
        raise ValueError('A mandatory administrator policy controls this interface.')
    if preset=='custom' and not set(categories)<=installed_builtin(info):
        raise ValueError('The selected filter lists are not installed on this server.')
    if not validate_only: s.put(default_key(account.id,ident),dict(name=iface.name,node_id=iface.node_id,public_key=iface.public_key,preset=preset,categories=categories))
    return selection


def engine_health(account):
    """Aggregate verified host state for owned configurations; never return host keys."""
    from .interface_ownership import inventory, identity
    permissions=set(account.spec.get('permissions',[]))
    allowed=set(account.spec.get('interfaces',[]))
    ifaces,owners=inventory()
    dedicated={iid for iid in allowed if iid in ifaces and not (set(owners[identity(ifaces[iid])])-{account.id})}
    rows=(db.session.query(Ownership,Peer).join(Peer,Peer.id==Ownership.peer_id)
          .filter(Ownership.account_id==account.id,Ownership.deleted.is_(False),Peer.iface_id.in_(allowed)).limit(5001).all())
    groups=defaultdict(list); counts={'protected':0,'unfiltered':0,'unknown':0}
    truncated=len(rows)>5000
    target_states=defaultdict(lambda: {'states':set(),'profiles':set()})
    def record(targets,state,preset=None):
        for target in targets:
            target_states[target]['states'].add(state)
            if preset in ('security','family','custom'):target_states[target]['profiles'].add(preset)
    for owner,peer in rows[:5000]:
        if ('subscriptions' if owner.subscription_id else 'peers') not in permissions:continue
        targets=[f'subscriptions:{owner.subscription_id}' if owner.subscription_id else f'peers:{peer.id}',f'interfaces:{peer.iface_id}']
        if peer.iface_id not in dedicated:
            counts['unknown']+=1;record(targets,'unknown');continue
        iface=ifaces[peer.iface_id]; node=iface.node_id or None
        groups[node].append((identity(iface)[1],peer.public_key,targets))
    hosts={ifaces[i].node_id or None for i in dedicated}; results=[]
    
    for index,node in enumerate(sorted(hosts,key=lambda n:n or 0)):
        label='Local server' if node is None else 'Assigned remote server'
        state='unavailable'; info={}
        if index<4:
            try:
                label,call=transport(node);info=call('status',{})
                outdated=info.get('engine_update_required') or (info.get('ready') and not all(info.get(k) is True for k in ('delegated_assign','delegated_interface_overrides','delegated_custom_builtin')))
                state='update' if outdated else 'ready' if info.get('ok') and info.get('ready') else 'unavailable'
            except Exception:pass
        else:state='not checked'
        results.append({'label':label,'state':state})
        profiles=info.get('profiles',[])
        if info.get('master_control') and info.get('master_enabled') is False:
            results[-1]['state']='protection paused'
            counts['unknown']+=len(groups[node])
            for _,_,targets in groups[node]:record(targets,'unknown')
            continue
        known=state=='ready' and not info.get('pending_until') and (not profiles or info.get('observed') is True)
        if not known:
            counts['unknown']+=len(groups[node])
            for _,_,targets in groups[node]:record(targets,'unknown')
            continue
        whole={i:profile for profile in profiles if profile.get('scope')=='interface' for i in profile.get('interfaces',[])}
        individual={(x['interface'],x['public_key']):profile for profile in profiles if profile.get('scope')=='peer' for x in profile.get('peers',[])}
        for iface,key,targets in groups[node]:
            profile=individual.get((iface,key)) or whole.get(iface)
            state='protected' if profile else 'unknown' if str(account.id) in info.get('paused_delegates',[]) else 'unfiltered'
            counts[state]+=1;record(targets,state,profile.get('preset') if profile else None)
    
    summaries={} if truncated else {target:{'state':'unknown' if 'unknown' in value['states'] else 'mixed' if len(value['states'])>1 or len(value['profiles'])>1 else next(iter(value['states'])),'profiles':sorted(value['profiles'])} for target,value in target_states.items()}
    return {'hosts':results,'counts':None if truncated else counts,'targets':summaries}


def switch_context(account):
    if GRANT not in account.spec.get('permissions',[]) or account.spec.get('content_protection','none')!='none':
        raise ValueError('Optional protection is administrator-managed or unavailable.')
    interfaces=account.spec.get('interfaces',[])
    if not interfaces: raise ValueError('No assigned interfaces.')
    hosts=set(); items=[]
    from werkzeug.exceptions import HTTPException
    for ident in interfaces:
        try:
            iface=default_interface(account,ident)
            hosts.add(iface.node_id or None)
            for group in customer_groups(account,'interfaces',ident,allow_empty=True).values(): items.extend(group)
        except HTTPException as exc:
            if exc.code in (403,404):
                raise ValueError('An assigned interface or customer is no longer available. Ask the administrator to review the account.') from None
            raise
    if len(hosts)!=1 or len(items)>128: raise ValueError('Workspace switching currently supports one host and up to 128 configurations.')
    node=next(iter(hosts));return node,items


def switch_status(account):
    try:
        node,items=switch_context(account);_,call=transport(node);info=call('status',{})
        if not info.get('ok') or not info.get('ready') or info.get('delegate_switch') is not True:
            return {'available':False,'reason':'Host engine update required or unavailable.'}
        enabled=str(account.id) not in info.get('paused_delegates',[])
        if info.get('master_enabled') is not True or info.get('pending_until') or (info.get('profiles') and not info.get('observed')):
            return {'available':False,'enabled':enabled,'host_paused':info.get('master_enabled') is False,'reason':'Host protection is off or awaiting verification.'}
        return {'available':True,'enabled':enabled,'reason':''}
    except ValueError as exc:
        return {'available':False,'reason':str(exc)[:220]}
    except Exception:
        return {'available':False,'reason':'Workspace protection status unavailable. Ask the administrator to check the host and assigned interfaces.'}


def execute_switch(account,data,on_external_start):
    from .provision_queue import Rejected
    try:
        if type(data.get('enabled')) is not bool: raise ValueError('Invalid switch value')
        node,items=switch_context(account);label,call=transport(node);info=call('status',{})
        if not info.get('ok') or not info.get('ready') or info.get('delegate_switch') is not True:
            raise ValueError('Host engine unavailable or requires an update.')
        if info.get('master_enabled') is not True:
            raise ValueError('Administrator host protection is off.')
        if info.get('pending_until'):
            raise ValueError('Administrator deployment is awaiting verification.')
        if info.get('profiles') and not info.get('observed'):
            raise ValueError('Host protection health is unverified.')
        if (str(account.id) not in info.get('paused_delegates',[])) == data['enabled']:
            return {'protection':{'state':'confirmed','hosts':[{'label':label,'ok':True,'status':'Workspace already '+('enabled' if data['enabled'] else 'disabled')}],'client_verified':False}}
    except ValueError as exc:
        raise Rejected('Workspace protection switch unavailable: '+str(exc)[:180]) from None
    except Exception as exc:
        current_app.logger.warning('AdGuard workspace switch preflight account=%s error=%s',account.id,type(exc).__name__)
        raise Rejected('Workspace protection preflight unavailable. Ask the administrator to check the assigned host.') from None
    on_external_start()
    result=call('delegate-switch',{'revision':info['revision'],'delegate_owner':str(account.id),'enabled':data['enabled'],'custom_allowed':CUSTOM_GRANT in account.spec.get('permissions',[]),'peers':[{k:p[k] for k in ('interface','public_key')} for p in items]})
    if not result.get('ok') or result.get('delegate_switch') is not True or (str(account.id) not in result.get('paused_delegates',[]))!=data['enabled']:
        raise RuntimeError('Workspace switch not confirmed. Review host state before retrying.')
    fresh=db.session.get(Account,account.id,populate_existing=True,with_for_update=True)
    if not fresh or not s.active(fresh) or fresh.spec!=account.spec or fresh.session_version!=account.session_version or switch_context(fresh)!=(node,items):
        raise RuntimeError('Workspace authorization or targets changed during host operation.')
    s.audit('reseller:'+str(account.id),'delegated_adguard_switch','enabled='+str(data['enabled']))
    return {'protection':{'state':'confirmed','hosts':[{'label':label,'ok':True,'status':'Optional protection '+('resumed' if data['enabled'] else 'paused')}],'client_verified':False}}


def validate_batch(account, data):
    """Validate identity and shape again at execution, never trust browser labels."""
    if isinstance(data,dict) and set(data)=={'enabled'} and type(data['enabled']) is bool:
        switch_context(account);return {},[]
    if not isinstance(data, dict) or set(data) != {'targets','preset','categories','future'}:
        raise ValueError('Invalid protection request.')
    preset, categories, targets = data['preset'], data['categories'], data['targets']
    if not isinstance(preset,str) or preset not in PRESETS or not isinstance(categories,list) or any(not isinstance(x,str) or x not in BUILTIN_LISTS for x in categories) or len(set(categories))!=len(categories) or bool(categories)!=(preset=='custom'):
        raise ValueError('Invalid protection profile.')
    grants=account.spec.get('permissions',[])
    if GRANT not in grants or account.spec.get('content_protection','none')!='none' or (preset=='custom' and CUSTOM_GRANT not in grants):
        raise ValueError('Protection is administrator-managed or not permitted.')
    if type(data['future']) is not bool or not isinstance(targets,list) or not 1<=len(targets)<=32:
        raise ValueError('Select 1–32 targets.')
    seen=set(); groups=defaultdict(list); configs=set(); defaults=[]; default_hosts=set()
    for target in targets:
        if not isinstance(target,dict) or set(target)!={'kind','id'} or not isinstance(target['kind'],str) or target['kind'] not in ('peers','subscriptions','interfaces') or type(target['id']) is not int or not 0<target['id']<=2**53-1:
            raise ValueError('Invalid target.')
        kind, ident=target['kind'],target['id']
        if (kind,ident) in seen: raise ValueError('Duplicate target.')
        seen.add((kind,ident))
        if data['future'] and kind!='interfaces': raise ValueError('Future defaults require interface targets.')
        if kind=='interfaces':
            iface=default_interface(account,ident)
            if data['future']:
                defaults.append(ident); default_hosts.add(iface.node_id or None)
        for node, items in customer_groups(account,kind,ident,allow_empty=data['future'] and kind=='interfaces').items():
            for item in items:
                if item['configuration_id'] not in configs:
                    configs.add(item['configuration_id']); groups[node].append(item)
    if len(configs)>128 or len(set(groups)|default_hosts)>4: raise ValueError('Select at most 128 configurations across four servers.')
    return groups, defaults


def execute_batch(account, data, on_external_start, definition_ref=None, review_members=False):
    with locked_host_io():
        return _execute_batch(account, data, on_external_start, definition_ref, review_members)


def _execute_batch(account, data, on_external_start, definition_ref=None, review_members=False):
    if isinstance(data,dict) and set(data)=={'enabled'}:
        return execute_switch(account,data,on_external_start)
    from .provision_queue import Rejected
    try:
        groups, defaults=validate_batch(account,data)
        if definition_ref is not None:
            from .adguard_membership import check_reference
            check_reference(account, definition_ref, data['preset'], data['categories'])
        if review_members:
            if not definition_ref or defaults or any(x['kind']=='interfaces' for x in data['targets']):
                raise ValueError('Review requires named customer assignments.')
            from .adguard_membership import require_members
            require_members(account, groups, definition_ref)
        
        rows, lists=inspect_groups(groups,str(account.id))
        if groups and (not rows or not all(row['can_manage'] for row in rows)):
            raise ValueError('A selected configuration is locked or unavailable. No changes applied.')
        if groups and data['preset']=='custom' and not set(data['categories'])<={x['id'] for x in lists}:
            raise ValueError('Selected lists are not installed on every target host.')
        for ident in defaults:
            save_default(account,ident,{'rp_protection_preset':data['preset'],'rp_protection_categories':','.join(data['categories'])},validate_only=True)
    except ValueError as exc:
        raise Rejected(str(exc)) from None
    on_external_start()
    result=apply_groups(groups,str(account.id),data['preset'],data['categories']) if groups else {'ok':True,'hosts':[]}
    if not result.get('ok'):
        
        raise RuntimeError('Protection not confirmed on all hosts.')
    fresh=db.session.get(Account,account.id,populate_existing=True,with_for_update=True)
    if not fresh or not s.active(fresh) or not fresh.spec.get('panel_access') or fresh.session_version!=account.session_version or fresh.spec!=account.spec:
        raise RuntimeError('Workspace authorization changed during protection operation.')
    current_groups,current_defaults=validate_batch(fresh,data)
    if dict(current_groups)!=dict(groups) or current_defaults!=defaults:
        raise RuntimeError('Protection targets changed during host operation.')
    if definition_ref is not None:
        from .adguard_membership import check_reference
        check_reference(fresh,definition_ref,data['preset'],data['categories'])
    account=fresh
    for ident in defaults:
        iface=default_interface(account,ident)
        value={} if data['preset']=='inherit' else dict(name=iface.name,node_id=iface.node_id,public_key=iface.public_key,preset=data['preset'],categories=data['categories'])
        s.put(default_key(account.id,ident),value)
    from .adguard_membership import remember
    remember(account, groups, definition_ref)
    s.audit('reseller:'+str(account.id),'delegated_adguard_batch',f"targets={len(data['targets'])}; preset={data['preset']}; confirmed=True")
    return {'protection':{'state':'confirmed','hosts':result['hosts'],'client_verified':False},'targets':len(data['targets']),'defaults':len(defaults)}


def register(bp, member):
    from .adguard_templates import register as register_templates, expand_batch, resolve
    from .adguard_membership import reference
    register_templates(bp, member)
    @bp.post('/r/api/adguard/batch')
    @member(GRANT)
    def delegated_batch():
        if request.content_length is None or request.content_length>8192: abort(413)
        data=request.get_json(silent=True)
        try:
            if not isinstance(data,dict):
                raise ValueError('Invalid protection request.')
            ident=data.get('definition')
            expected=data.pop('definition_revision',None)
            review=data.pop('review_members',False)
            if type(review) is not bool or (review and not ident):
                raise ValueError('Invalid member review.')
            ref=reference(ident,resolve(g.reseller,ident)) if ident else None
            if expected is not None and (not ref or expected!=ref['revision']):
                raise ValueError('Saved protection changed. Reopen the selector.')
            data=expand_batch(g.reseller,data)
            groups, defaults=validate_batch(g.reseller,data)
            if review:
                if defaults or any(x['kind']=='interfaces' for x in data['targets']):
                    raise ValueError('Review requires named customer assignments.')
                from .adguard_membership import require_members
                require_members(g.reseller,groups,ref)
            from .provision_queue import submit_web
            return submit_web(g.reseller,{'section':'adguard','action':'protection','batch':data, **({'definition_ref':ref} if ref else {}), **({'review_members':True} if review else {})})
        except ValueError as exc:
            return {'error':str(exc)},409

    @bp.route('/r/api/adguard/workspace-switch',methods=['GET','POST'])
    @member(GRANT)
    def workspace_switch():
        if request.method=='GET':
            from .worker_compat import status as worker_status
            runtime=worker_status(current_app.instance_path)
            result=switch_status(g.reseller)
            if not runtime['ready']:
                result.update(available=False, reason=runtime['reason'])
            return {'ok':True,**result,'worker_ready':runtime['ready'],'worker_code':runtime['code']}
        data=request.get_json(silent=True)
        if request.content_length is None or request.content_length>1024 or not isinstance(data,dict) or set(data)!={'enabled'} or type(data['enabled']) is not bool: return {'error':'Invalid switch request'},400
        try:
            switch_context(g.reseller)
            from .provision_queue import submit_web
            return submit_web(g.reseller,{'section':'adguard','action':'protection','batch':data})
        except ValueError as exc: return {'error':str(exc)},409

    @bp.get('/r/api/adguard/engine-health')
    @member(GRANT)
    def delegated_engine_health():
        return {'ok':True,**engine_health(g.reseller)}
    @bp.route('/r/api/adguard/defaults/<int:ident>',methods=['GET','POST'])
    @member(GRANT)
    def delegated_default(ident):
        aid=g.reseller.id
        if ident not in g.reseller.spec.get('interfaces',[]):abort(403)
        try:
            if request.method=='GET':
                iface=default_interface(g.reseller,ident)
                selected=get_default(g.reseller,iface)
                return {'ok':True,'preset':selected[0] if selected else 'inherit','categories':selected[1] if selected else []}
            data=request.get_json(silent=True)
            if request.content_length is None or request.content_length>1024 or not isinstance(data,dict) or set(data)!={'rp_protection_preset','rp_protection_categories'}:
                abort(400)
            with s.locked(aid,additional_interfaces=[ident]):
                account=db.session.get(Account,aid,with_for_update=True,populate_existing=True)
                if not account or not s.active(account) or GRANT not in account.spec.get('permissions',[]) or not account.spec.get('panel_access') or session.get('rp_version')!=account.session_version or session.get('rp_until',0)<s.now().timestamp():abort(403)
                if account.spec.get('content_protection','none')!='none':abort(403)
                with locked_host_io():
                    selected=save_default(account,ident,data)
                s.audit('reseller:'+str(aid),'adguard_interface_default',f'interface={ident}; preset={selected[0] if selected else "inherit"}')
                return {'ok':True,'preset':selected[0] if selected else 'inherit','categories':selected[1] if selected else []}
        except ValueError as exc:
            return {'ok':False,'error':str(exc)},409
        except s.WorkspaceLockTimeout:
            return {'ok':False,'error':'Interface operation is busy. Refresh and retry.'},409

    @bp.post('/r/api/<section>/<int:ident>/protection/test')
    @member(GRANT)
    def delegated_protection_test(section, ident):
        data=request.get_json(silent=True)
        if request.content_length is None or request.content_length>1024 or not isinstance(data,dict) or set(data)!={'configuration_id','domain'}:
            abort(400)
        cid,domain=data['configuration_id'],data['domain']
        if type(cid) is not int or not 0<cid<=2**53-1 or not isinstance(domain,str):
            abort(400)
        domain=domain.strip().lower().rstrip('.')
        if not 1<=len(domain)<=253 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+',domain):
            return {'ok':False,'error':'Enter a hostname, not a URL.'},400
        aid=g.reseller.id
        try:
            
            
            with s.locked(aid):
                account=db.session.get(Account,aid,with_for_update=True,populate_existing=True)
                if not account or not s.active(account) or GRANT not in account.spec.get('permissions',[]) or not account.spec.get('panel_access') or session.get('rp_version')!=account.session_version or session.get('rp_until',0)<s.now().timestamp():
                    abort(403)
                groups=customer_groups(account,section,ident,[cid] if section=='interfaces' else None)
                with split_host_reads():
                    return {'ok':True,'probe':scoped_dns_probe(groups,cid,domain)}
        except ValueError as exc:
            return {'ok':False,'error':str(exc)},409
        except s.WorkspaceLockTimeout:
            return {'ok':False,'error':'Customer operation is busy. Refresh and retry.'},409
        except Exception as exc:
            from werkzeug.exceptions import HTTPException
            if isinstance(exc,HTTPException):raise
            return {'ok':False,'error':'Resolver response unavailable. Contact your administrator.'},503

    @bp.get('/r/adguard')
    @member(GRANT)
    def delegated_adguard_page():
        account = g.reseller
        sections = [name for name in ('peers', 'subscriptions') if name in account.spec.get('permissions', [])]
        return render_template('reseller/adguard.html', reseller_mode=True, account=account,
                               section='adguard', customer_sections=sections,
                               HAS_NODES=False, HAS_SETTINGS=False)

    @bp.route('/r/api/<section>/<int:ident>/protection', methods=['GET', 'POST'])
    @member(GRANT)
    def delegated_protection(section, ident):
        account_id = g.reseller.id
        try:
            if request.method == 'GET':
                rows, lists = inspect_groups(customer_groups(g.reseller, section, ident), str(account_id))
                allowed = bool(g.reseller.spec.get('content_protection','none') == 'none' and rows and (any(r['can_manage'] for r in rows) if section == 'interfaces' else all(r['can_manage'] for r in rows)))
                return {'ok':True,'items':rows,'can_manage':allowed,'custom_lists':lists if allowed and CUSTOM_GRANT in g.reseller.spec.get('permissions',[]) else []}
            if request.content_length is None or request.content_length > 4096:
                abort(413)
            data = request.get_json(silent=True)
            if not isinstance(data,dict) or not set(data)<={'preset','categories','configuration_ids'} or not isinstance(data.get('preset'),str) or data['preset'] not in PRESETS:
                abort(400)
            categories=data.get('categories',[])
            selection=data.get('configuration_ids')
            if section == 'interfaces':
                if (not isinstance(selection,list) or not 1<=len(selection)<=128 or
                    any(type(x) is not int or not 0<x<=2**53-1 for x in selection) or len(set(selection))!=len(selection)):
                    abort(400)
            elif 'configuration_ids' in data:
                abort(400)
            if (not isinstance(categories,list) or any(not isinstance(c,str) or c not in BUILTIN_LISTS for c in categories)
                or len(categories)!=len(set(categories)) or (data['preset']=='custom' and not categories) or (data['preset']!='custom' and categories)):
                abort(400)
            
            
            with s.locked(account_id):
                account = db.session.get(Account, account_id, with_for_update=True, populate_existing=True)
                if not account or not s.active(account) or not account.spec.get('panel_access') or GRANT not in account.spec.get('permissions', []) or session.get('rp_version') != account.session_version or session.get('rp_until',0) < s.now().timestamp():
                    abort(403)
                if account.spec.get('content_protection', 'none') != 'none':
                    return {'ok': False, 'error': 'This plan requires administrator-managed protection.'}, 409
                if data['preset']=='custom' and CUSTOM_GRANT not in account.spec.get('permissions',[]):
                    abort(403)
                groups = customer_groups(account, section, ident, selection)
                with locked_host_io():
                    result = apply_groups(groups, str(account_id), data['preset'], categories)
                fresh=db.session.get(Account,account_id,populate_existing=True,with_for_update=True)
                if not fresh or not s.active(fresh) or fresh.session_version!=account.session_version or fresh.spec!=account.spec or dict(customer_groups(fresh,section,ident,selection))!=dict(groups):
                    return {'ok':False,'error':'Workspace authorization or target identity changed. Review host status before retrying.'},409
                account=fresh
                if result['ok']:
                    from .adguard_membership import remember
                    remember(account, groups, None)
                s.audit('reseller:'+str(account_id), 'delegated_adguard', f'{section}={ident}; preset={data["preset"]}; confirmed={result["ok"]}')
                if not result['ok']:
                    result.setdefault('error', 'Protection not confirmed on every server. Refresh before retrying; completed servers may already have changed.')
                
                return result
        except ValueError as exc:
            return {'ok': False, 'error': str(exc)}, 409
        except s.WorkspaceLockTimeout:
            return {'ok': False, 'error': 'Customer operation is busy. Refresh and retry.'}, 409
