#!/usr/bin/env python3
"""Content Protection host controller. Single atomic profile set per host; opt-in only."""
import copy
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time


try:
    import engine_base as base
except ModuleNotFoundError:
    import content_protection as base

import content_protection_peers as peer_scope
import content_protection_categories as category_scope
import content_protection_adguard as adguard
import content_protection_sources as sources
import content_protection_doh as doh
import hashlib

PORTS = adguard.PORTS
VERSION = 5
BOOT = Path('/proc/sys/kernel/random/boot_id')


def boot_id():
    return BOOT.read_text().strip()


def service(port):
    return f'wgpanel-content-resolver@{port}.service'


def load():
    s = base.load()
    if s.get('version') != VERSION:
        if s.get('active') or s.get('pending'):
            raise RuntimeError('Disable older content protection before upgrading')
        return {'version': VERSION, 'revision': 'initial', 'active': [], 'pending': None,
                'boot': boot_id(), 'persist': False, 'message': 'Not enabled', 'failures': 0}
    return s


def master_enabled(s):
    return s.get('paused_config') is None and bool(s.get('master_armed', bool(s.get('active'))))


def save(s, delegated=None):
    s['revision'] = secrets.token_hex(16)
    
    
    s['delegated_owners'] = delegated if delegated is not None else {}
    base.save(s)


def normalize(data, devices):
    raw = data.get('profiles')
    if not isinstance(raw, list) or not 1 <= len(raw) <= len(PORTS):
        raise ValueError('Select 1–4 profiles')
    if type(data.get('persist', False)) is not bool:
        raise ValueError('Invalid reboot preference')
    seen, whole, names, result, cache = {}, {}, set(), [], {}
    for i, row in enumerate(raw):
        if not isinstance(row, dict):
            raise ValueError('Invalid profile')
        name = row.get('name', '')
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 60 or any(ord(c)<32 for c in name):
            raise ValueError('Profile name must contain 1–60 printable characters')
        name = name.strip()
        if name.casefold() in names:
            raise ValueError('Profile names must be unique')
        names.add(name.casefold())
        policy = base.normalize(row, devices)
        scope, peers = peer_scope.normalize(row, policy['devices'], base, cache)
        override=row.get('allow_customer_override',False)
        if type(override) is not bool or (override and scope!='interface'):
            raise ValueError('Customer overrides are only available for interface defaults')
        for n in policy['interfaces']:
            if scope=='interface':
                if n in whole: raise ValueError('Conflicting whole-interface assignments')
                whole[n]=override
            else:
                previous=seen.setdefault(n,set())
                keys={p['public_key'] for p in peers if p['interface']==n}
                if previous.intersection(keys): raise ValueError('Conflicting peer assignments')
                previous.update(keys)
        extra=category_scope.normalize(base,row)
        if policy['preset']=='custom' and not (extra['categories'] or policy['blocked']):
            raise ValueError('Custom protection needs a category list or blocked domain')
        entry=dict(policy, name=name, port=PORTS[i], scope=scope, peers=peers, **extra)
        if entry.get('restrict_doh') and row.get('doh_revision'):
            doh.snapshot(base,category_scope,row['doh_revision']); entry['doh_revision']=row['doh_revision']
        if override: entry['allow_customer_override']=True
        entry['bind_addresses']=adguard.bind_addresses(base,entry)
        result.append(entry)
    if any(n in whole and not whole[n] for n in seen):
        raise ValueError('Conflicting mandatory whole-interface or peer assignments')
    return result


def config(p):
    return adguard.config(base, category_scope, p, bind=p['bind_addresses'])


def override_addresses(profiles, profile, name, family):
    if profile.get('scope')!='interface' or not profile.get('allow_customer_override'): return []
    import ipaddress
    return sorted({a for p in profiles if p['scope']=='peer' for peer in p['peers'] if peer['interface']==name for a in peer['addresses'] if ipaddress.ip_address(a).version==(4 if family=='inet' else 6)})


def policy_matches(profiles, profile, name, family):
    excluded=override_addresses(profiles,profile,name,family)
    if excluded:
        return [('ip' if family=='inet' else 'ip6')+' saddr != { '+', '.join(excluded)+' } ']
    return peer_scope.matches(profile,name,family)


def rules(profiles, exists=False, *, redirect=True):
    lines = ['delete table inet '+base.TABLE] if exists else []
    if not profiles:
        return '\n'.join(lines)+'\n' if lines else ''
    lines += ['table inet '+base.TABLE+' {']
    endpoint_sets={}
    for p in profiles:
        rev=p.get('doh_revision')
        if not redirect or not p.get('restrict_doh') or not rev or rev in endpoint_sets: continue
        by_family={}
        value=doh.policy(base,category_scope,p)
        for family,version,typ in [('inet',4,'ipv4_addr'),('inet6',6,'ipv6_addr')]:
            ips=[a for a in value['ips'] if base.ipaddress.ip_address(a).version==version]
            if ips:
                name='doh_'+str(len(endpoint_sets))+'_'+str(version)
                lines.append(' set '+name+' { type '+typ+'; elements = { '+', '.join(ips)+' }; }')
                by_family[family]='@'+name
        endpoint_sets[rev]=by_family
    lines += [' chain dns_redirect {',
              '  type nat hook prerouting priority -105; policy accept;']
    for p in profiles:
        port = p['port']
        if port not in PORTS: raise ValueError('Invalid resolver port')
        for d in p['devices']:
            n = d['name']
            if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', n): raise ValueError('Invalid interface name')
            for family in d['families']:
                for proto in ('udp','tcp'):
                    if redirect:
                        for source in policy_matches(profiles,p,n,family):
                            lines.append(f'  iifname "{n}" meta nfproto {dict(inet="ipv4",inet6="ipv6")[family]} {source}{proto} dport 53 counter redirect to :{port}')
    lines += [' }',' chain resolver_guard {','  type filter hook input priority -150; policy accept;']
    
    for p in profiles:
        for proto in ('udp','tcp'):
            port=p['port']
            for n in ['lo']+p['interfaces']:
                if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}',n): raise ValueError('Invalid interface name')
                overridden=p.get('scope','interface')=='interface' and any(override_addresses(profiles,p,n,f) for f in ('inet','inet6'))
                if n=='lo' or (p.get('scope','interface')=='interface' and not overridden):
                    lines.append(f'  iifname "{n}" {proto} dport {port} return')
                else:
                    families=next((d['families'] for d in p['devices'] if d['name']==n),[])
                    for family in families:
                        for source in policy_matches(profiles,p,n,family):
                            
                            
                            qualifier=('meta nfproto '+('ipv4' if family=='inet' else 'ipv6')+' ') if overridden else ''
                            lines.append(f'  iifname "{n}" {qualifier}{source}{proto} dport {port} return')
            lines.append(f'  {proto} dport {port} counter drop')
    lines += [' }',' chain encrypted_dns_guard {','  type filter hook forward priority -105; policy accept;']
    if redirect:
        for p in profiles:
            if not p.get('restrict_dot'): continue
            for d in p['devices']:
                for family in d['families']:
                    for source in policy_matches(profiles,p,d['name'],family):
                        for proto in ('tcp','udp'):
                            lines.append(f'  iifname \"{d["name"]}\" meta nfproto {dict(inet="ipv4",inet6="ipv6")[family]} {source}{proto} dport 853 counter drop')
    lines += [' }']
    if any(p.get('restrict_doh') for p in profiles):
        lines += [' chain doh_guard {','  type filter hook forward priority -105; policy accept;']
        if redirect:
            for p in profiles:
                if not p.get('restrict_doh'): continue
                for d in p['devices']:
                    for family in d['families']:
                        addr='ip' if family=='inet' else 'ip6'
                        destinations=endpoint_sets.get(p['doh_revision'],{}).get(family) if p.get('doh_revision') else '{ '+', '.join(base.DOH_ENDPOINTS[family])+' }'
                        if not destinations: continue
                        for source in policy_matches(profiles,p,d['name'],family):
                            for proto in ('tcp','udp'):
                                lines.append(f'  iifname "{d["name"]}" {source}{addr} daddr {destinations} {proto} dport 443 counter drop')
        lines += [' }']
    lines += ['}']
    return '\n'.join(lines)+'\n'


def apply_rules(profiles, *, redirect=True):
    batch = rules(profiles, base.nft_table(), redirect=redirect)
    if batch:
        base.run(['nft','-c','-f','-'],data=batch)
        base.run(['nft','-f','-'],data=batch)


def firewall_fingerprint():
    if not base.nft_table(): return None
    raw=json.loads(base.run(['nft','-j','list','table','inet',base.TABLE]).stdout)
    def stable(x):
        if isinstance(x,list): return [stable(y) for y in x]
        if isinstance(x,dict):
            return {k: ({} if k=='counter' and isinstance(v,dict) else stable(v)) for k,v in x.items() if k not in ('handle','metainfo')}
        return x
    items=[stable(x) for x in raw['nftables'] if 'metainfo' not in x]
    if not items: raise RuntimeError('Empty protection table')
    return hashlib.sha256(json.dumps(items,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def matches_firewall(s):
    return bool(s.get('rule_fingerprint') and firewall_fingerprint()==s['rule_fingerprint'])


def service_active(port):
    return base.run(['systemctl','is-active','--quiet',service(port)],check=False).returncode == 0


def health(p, full=False):
    
    old_port, old_service = base.PORT, base.SERVICE
    try:
        base.PORT, base.SERVICE = p['port'], service(p['port'])
        base.health(p,full=full)
        if full and p.get('restrict_doh'):
            names=doh.policy(base,category_scope,p)['hosts']
            preferred=[x for x in ('chrome.cloudflare-dns.com','dns.google') if x in names]
            for name in (preferred+[x for x in names if x not in preferred])[:2]:
                rc,n,raw=base.query('127.0.0.1',name,True)
                if rc or not n or not base._zero_answer(raw): raise RuntimeError('Known encrypted DNS hostname probe failed: '+name)
        if full and (p.get('categories') or p.get('blocked')):
            if p.get('category_revisions'):
                sample=adguard.compile_filter(base,category_scope,p,report=False)['sample']
            else:
                effective=category_scope.domains(base,p)
                sample=effective[0] if effective else None
            if sample:
                rc,n,raw=base.query('127.0.0.1',sample,True)
                if rc or not n or not base._zero_answer(raw): raise RuntimeError('Local category/domain probe failed')
    finally:
        base.PORT, base.SERVICE = old_port, old_service


def validate(profiles, previous, *, reuse_resolvers=False, restoring=False):
    exists=base.nft_table()
    if exists and not previous:
        raise RuntimeError('Unexpected protection table; refusing to overwrite it')
    owned = {p['port'] for p in previous}
    prepared={}
    validation_deadline=time.monotonic()+145
    total=0
    native_count=0
    for p in profiles:
        port = p['port']
        if port not in owned and (service_active(port) or base.run(['ss','-H','-lntu','sport = :'+str(port)]).stdout.strip()):
            raise RuntimeError(f'Resolver port {port} is occupied')
        if port not in owned and base.run(['ss','-H','-lnt','sport = :'+str(port+adguard.WEB_OFFSET)]).stdout.strip():
            raise RuntimeError(f'Private management port {port+adguard.WEB_OFFSET} is occupied')
        if reuse_resolvers: continue
        text=config(p)
        artifact=getattr(text,'artifact',None)
        if artifact:
            native_count+=artifact['count']
            total+=artifact['path'].stat().st_size
            if not restoring: adguard.check_memory(native_count)
        total+=len(text.encode('ascii'))
        if total>96*1024*1024: raise ValueError('Host policy configuration exceeds 96 MiB; choose smaller lists')
        adguard.validate(base,text,deadline=validation_deadline)
        prepared[port]=text
    base.run(['nft','-c','-f','-'],data=rules(profiles,exists))
    return prepared


def start_resolver(p):
    port=p['port']
    try:
        base.run(['systemctl','start',service(port)],timeout=30)
        adguard.progress('verify')
        
        
        
        deadline=time.monotonic()+25
        while True:
            try:
                health(p,full=True)
                break
            except (ConnectionError, TimeoutError) as exc:
                if time.monotonic()>=deadline or not service_active(port):
                    raise RuntimeError('DNS listener did not become ready: '+str(exc)) from exc
                time.sleep(.5)
    except Exception as exc:
        try:
            result=base.run(['systemctl','show','-p','ActiveState','-p','SubState','-p','Result','-p','ExecMainStatus','-p','MainPID',service(port)],check=False)
            details=result.stdout.strip().replace(chr(10),'; ')
        except Exception:
            details='service status unavailable'
        raise RuntimeError(f'AdGuard resolver {port} could not start or pass DNS checks ({details}): {str(exc)[:250]}. Run journalctl -u {service(port)} -n 40 --no-pager on the selected host.') from exc


def smoke_test():
    
    with base.locked():
        s=load()
        if s['active'] or s['pending'] or base.nft_table():
            raise RuntimeError('Disable protection and resolve pending deployments before running the startup test')
        port=PORTS[0]
        if service_active(port) or base.run(['ss','-H','-lntu','sport = :'+str(port)]).stdout.strip() or base.run(['ss','-H','-lnt','sport = :'+str(port+adguard.WEB_OFFSET)]).stdout.strip():
            raise RuntimeError('Resolver or management port occupied; startup test refused')
        p={'name':'Loopback startup check','preset':'security','port':port,'interfaces':[],'devices':[],'blocked':[],'allowed':[],'categories':[],'category_revisions':{},'restrict_doh':True}
        text=adguard.config(base,category_scope,p,bind=['127.0.0.1'],startup_probe=True)
        adguard.validate(base,text)
        adguard.write_config(base,p,text)
        try:
            start_resolver(p)
        finally:
            base.run(['systemctl','stop',service(port)],timeout=30)
            if service_active(port): raise RuntimeError('Loopback resolver did not stop; inspect the service before enabling protection')
        return 'Loopback-only AdGuard start, native filter file, UDP/TCP upstream DNS and shutdown passed; no tunnel or firewall changes'


def activate(profiles, previous, prepared=None):
    adguard.progress("activate")
    
    if previous:
        apply_rules(previous,redirect=False)
        for p in previous:
            base.run(['systemctl','stop',service(p['port'])],timeout=20)
    if not profiles:
        apply_rules([])
        return
    apply_rules(profiles,redirect=False)
    for p in profiles:
        port=p['port']
        text=prepared[port] if prepared is not None else config(p)
        if prepared is None: adguard.validate(base,text)
        adguard.write_config(base,p,text)
        start_resolver(p)
    if normalize({'profiles':profiles},base.inventory()) != profiles:
        raise RuntimeError('Tunnel or peer inventory changed during activation')
    
    base.check_nat_compatibility()
    apply_rules(profiles)


def finish_automatic(s, profiles, persist, *, owners=None, resume=False, individual_paused=None):
    base.check_nat_compatibility()
    if profiles and normalize({'profiles':profiles},base.inventory()) != profiles:
        raise RuntimeError('Tunnel or peer inventory changed during deployment')
    fingerprint=firewall_fingerprint() if profiles else None
    if profiles and not fingerprint:
        raise RuntimeError('Protection firewall unavailable')
    for p in profiles:
        health(p)
    if time.time() >= s['pending']['deadline']:
        raise RuntimeError('Deployment exceeded recovery window')
    previous_state=dict(s)
    revisions={p.get('doh_revision') for p in profiles if p.get('restrict_doh')}
    if len(revisions)==1:
        s['doh_default_revision']=next(iter(revisions))
    if resume:
        s.pop('paused_config',None)
        s['master_armed']=True
    s.update(active=profiles,pending=None,persist=bool(profiles) and persist,failures=0,
             message='Protection applied; automatic server checks passed',rule_fingerprint=fingerprint,
             last_health=time.time() if profiles else 0)
    if individual_paused is not None:
        s['individual_paused']=individual_paused
        s['master_armed']=True
    try:save(s,owners)
    except Exception:
        s.clear();s.update(previous_state);raise


def recover(s, reason, *, disable=False):
    pending=s.get('pending') or {}
    prior=[] if disable else pending.get('previous',[])
    persist=False if disable else pending.get('previous_persist',False)
    touched={p['port']:p for p in s.get('active',[])+pending.get('candidate',[])+pending.get('previous',[])}
    
    
    if touched:
        
        guard=[]
        for port in touched:
            rows=[p for p in s.get('active',[])+pending.get('candidate',[])+pending.get('previous',[]) if p['port']==port]
            guard.append(dict(rows[0],interfaces=[],devices=[],scope='peer',peers=[]))
        apply_rules(guard,redirect=False)
    for port in touched:
        base.run(['systemctl','stop',service(port)],timeout=20)
    apply_rules([])
    
    if prior:
        try:
            fresh=normalize({'profiles':prior},base.compatibility())
            prepared=validate(fresh,[],restoring=True)
            activate(fresh,[],prepared)
            prior=fresh
        except Exception:
            for p in prior:
                base.run(['systemctl','stop',service(p['port'])],timeout=20)
            apply_rules([])
            prior=[];persist=False
            reason+='; previous profile set could not be restored, enforcement disabled'
    s.update(active=prior,pending=None,persist=persist,boot=boot_id(),message=reason,failures=0,rule_fingerprint=firewall_fingerprint() if prior else None,last_health=time.time() if prior else 0)
    restored_owners=pending.get("switch_previous_owners") if prior==pending.get("previous",[]) and not disable else None
    save(s,restored_owners)


def individual_policy_reason(s, profile, observed):
    if s.get('pending'):
        return 'Resolve the current staged deployment first'
    if not master_enabled(s):
        return 'Turn on host protection first'
    if s['active'] and not observed:
        return 'Running protection is unhealthy; refresh host status first'
    owners = s.get('delegated_owners', {})
    active_keys = {p['interface']+'|'+p['public_key'] for row in s['active'] if row.get('scope')=='peer' for p in row.get('peers', [])}
    if not set(owners) <= active_keys:
        return 'Review inconsistent delegated assignments first'
    for owner, snapshot in s.get('delegate_pauses', {}).items():
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get('owners'), dict):
            return 'Review paused reseller assignments first'
        if owner in snapshot['owners'].values():
            return 'Resume or reconcile the paused reseller assignments first'
    selected_keys = {p['interface']+'|'+p['public_key'] for p in profile.get('peers', [])}
    if selected_keys.intersection(owners):
        return 'This policy contains reseller-managed customer assignments'
    return ''


def status(s):
    try:
        devices=base.compatibility(); ready=True; reason='Host prerequisites available'
        if base.nft_table() and not (s['active'] or s['pending']):
            ready=False;reason='Unexpected protection table; manual review required'
    except Exception as exc:
        devices=[];ready=False;reason=str(exc)
    observed=False
    try:
        observed=ready and bool(s['active']) and s['boot']==boot_id() and 0 <= time.time()-s.get('last_health',0) <= 120 and not s.get('failures') and matches_firewall(s) and all(service_active(p['port']) for p in s['active']) and normalize({'profiles':s['active']},devices)==s['active']
    except Exception: pass
    try: library=doh.summary(base,category_scope,s)
    except Exception as exc: library={'error':'Endpoint library unavailable: '+str(exc)[:300]}
    return {'ok':True,'version':VERSION,'ready':ready,'reason':reason,'devices':devices,'profiles':s['active'],
            'revision':s['revision'],'persist':s['persist'],'pending_until':(s['pending'] or {}).get('deadline'),
            'pending_id':(s['pending'] or {}).get('id'),'confirmable':bool(s['pending'] and s['active']==s['pending'].get('candidate') and observed and time.time()<s['pending']['deadline']),'message':s['message'],'observed':observed,'now':time.time(),'peer_scopes':True,'category_scopes':True,'named_lists':True,'automatic_activation':True,'auto_assign':True,'delegated_assign':True,'delegated_interface_overrides':True,'delegated_custom_builtin':True,'delegated_owners':s.get('delegated_owners',{}),'enhanced_dns':True,'customer_overrides':True,'doh_library':library,'category_catalog':category_scope.catalog(base),'resolver':'adguard-home','master_control':True,'individual_policy_control':True,'individual_paused':[x['profile'] for x in s.get('individual_paused',{}).values()],'individual_policy_locked':bool(s.get('delegated_owners') or s.get('delegate_pauses')),'individual_policy_reasons':{p['name']:individual_policy_reason(s,p,observed) for p in s['active']+[x['profile'] for x in s.get('individual_paused',{}).values()]},'delegate_switch':True,'paused_delegates':sorted(s.get('delegate_pauses',{})),'master_enabled':master_enabled(s),'paused_profiles':(s.get('paused_config') or {}).get('profiles',[]),'paused_persist':(s.get('paused_config') or {}).get('persist',False)}


def prune_stale_peer_profiles(active,devices):
    """Return a new profile set after known peer deletion/address change only.
    Never transfer an old assignment to a new key or address. Interface drift
    is still treated as unsafe and triggers the established fail-open path.
    """
    import copy
    live={d['name']:d for d in devices}; cache={}; changed=False; rows=copy.deepcopy(active)
    for p in rows:
        if any(live.get(d['name'])!=d for d in p['devices']): raise RuntimeError('Tunnel inventory changed')
        if p['scope']!='peer': continue
        keep=[]
        for peer in p['peers']:
            name=peer['interface']
            if name not in cache: cache[name]=peer_scope.inventory(live[name],base)
            if peer in cache[name]: keep.append(peer)
            else: changed=True
        p['peers']=keep;p['interfaces']=sorted({x['interface'] for x in keep})
    if not changed: raise RuntimeError('Unexpected inventory drift')
    rows=[p for p in rows if p['scope']=='interface' or p['peers']]
    return normalize({'profiles':rows},devices) if rows else []


def clean_stale_assignments(s,devices):
    candidate=prune_stale_peer_profiles(s['active'],devices)
    live_keys={x['interface']+'|'+x['public_key'] for p in candidate if p['scope']=='peer' for x in p['peers']}
    owners={k:v for k,v in s.get('delegated_owners',{}).items() if k in live_keys}
    base.check_nat_compatibility()
    if not matches_firewall(s): raise RuntimeError('Protection rules changed')
    prepared=validate(candidate,s['active']) if candidate else {}
    
    s['pending']={'id':secrets.token_hex(16),'previous':[],'candidate':candidate,'previous_persist':False,'deadline':time.time()+300};save(s)
    if same_resolvers(candidate,s['active']):
        for p in candidate: health(p)
        apply_rules(candidate)
    else: activate(candidate,s['active'],prepared)
    fingerprint=firewall_fingerprint() if candidate else None
    if candidate and not fingerprint: raise RuntimeError('Protection table missing after cleanup')
    s.update(active=candidate,pending=None,persist=bool(candidate) and s['persist'],failures=0,message='Removed stale peer assignments; other valid policies retained',rule_fingerprint=fingerprint,last_health=time.time() if candidate else 0);save(s, owners)


def watchdog(s):
    pending=s.get('pending')
    if pending and (s['boot']!=boot_id() or time.time()>=pending['deadline']):
        recover(s,'Interrupted or expired stage; previous policy restored if possible',
                disable=bool(pending.get('disable') or (s['boot']!=boot_id() and not pending.get('previous_persist'))))
    elif pending:
        
        
        if s['active']==pending.get('candidate') and s.get('rule_fingerprint'):
            try:
                base.check_nat_compatibility()
                if not matches_firewall(s): raise RuntimeError('Staged protection rules changed')
            except Exception as exc:
                recover(s,'Staged firewall changed: '+str(exc));return
        if any(p.get('scope')=='peer' for p in pending.get('candidate', [])):
            try:
                if normalize({'profiles':pending['candidate']},base.inventory()) != pending['candidate']:
                    raise RuntimeError('Selected peer inventory changed')
            except Exception as exc:
                recover(s,'Peer assignment invalid during stage: '+str(exc))
        return
    elif s['active'] and s['boot']!=boot_id():
        if not s['persist']:
            recover(s,'Reboot detected; persistence disabled',disable=True);return
        old=s['active'];owners=dict(s.get('delegated_owners',{}))
        
        if time.monotonic()<90:
            return
        
        try:
            fresh=normalize({'profiles':old},base.compatibility())
            if fresh!=old: raise RuntimeError('Tunnel inventory changed')
            
            prepared=validate(fresh,old)
            s['pending']={'id':secrets.token_hex(16),'previous':[],'candidate':fresh,'previous_persist':False,'deadline':time.time()+240}
            s['boot']=boot_id();save(s)
            activate(fresh,old,prepared)
            s.update(active=fresh,pending=None,failures=0,message='Confirmed protection restored after reboot',rule_fingerprint=firewall_fingerprint(),last_health=time.time());save(s, owners)
        except Exception as exc:
            recover(s,'Boot restore failed: '+str(exc),disable=True)
    elif s['active']:
        try:
            devices=base.inventory()
            if normalize({'profiles':s['active']},devices)!=s['active']:
                raise RuntimeError('Selected tunnel or peer inventory changed')
        except Exception as exc:
            
            
            try:
                clean_stale_assignments(s,base.inventory());return
            except Exception:
                if not s.get('pending'):
                    s['pending']={'id':secrets.token_hex(16),'previous':[],'candidate':s['active'],'deadline':0};save(s)
                recover(s,'Inventory changed; enforcement disabled: '+str(exc),disable=True)
                return
        try:
            base.check_nat_compatibility()
            if not matches_firewall(s): raise RuntimeError('Protection rules missing or changed')
            for p in s['active']: health(p)
            if s.get('failures') or time.time()-s.get('last_health',0)>=30:
                s.update(failures=0,last_health=time.time());base.save(s)
        except Exception as exc:
            s['failures']=s.get('failures',0)+1;base.save(s)
            if s['failures']>=2:
                s['pending']={'id':secrets.token_hex(16),'previous':[],'candidate':s['active'],'deadline':0};save(s)
                recover(s,'Fail-open recovery: '+str(exc),disable=True)


def customer_plan(active, data, devices, doh_default=None):
    """Plan an explicit assignment by public key, not a client-supplied IP.
    Whole-interface policies remain mandatory unless the administrator explicitly permits overrides.
    """
    import copy
    mode=data.get('preset'); selected=data.get('peers')
    if mode not in ('inherit','security','family','custom') or not isinstance(selected,list) or not 1<=len(selected)<=128:
        raise ValueError('Invalid customer protection request')
    cats=data.get('categories',[])
    if not isinstance(cats,list) or (mode=='custom' and not cats) or (mode!='custom' and cats):
        raise ValueError('Custom protection requires installed lists')
    names={d['name']:d for d in devices}; cache={}; keys=set(); eligible=[]
    for item in selected:
        if not isinstance(item,dict) or not isinstance(item.get('interface'),str) or not isinstance(item.get('public_key'),str): raise ValueError('Invalid customer identity')
        n,k=item['interface'],item['public_key']
        if n not in names or not peer_scope.KEY.fullmatch(k): raise ValueError('Customer interface or public key unavailable')
        if (n,k) in keys: continue
        keys.add((n,k))
        if n not in cache: cache[n]=peer_scope.inventory(names[n],base)
        match=next((x for x in cache[n] if x['public_key']==k),None)
        if not match: raise ValueError('Saved peer is not active or has ineligible source routes; retry after provisioning')
        eligible.append(match)
    profiles=copy.deepcopy(active)
    whole={n:p for p in profiles if p['scope']=='interface' for n in p['interfaces']}
    requested=category_scope.normalize(base,{'categories':cats,'restrict_dot':True,'restrict_doh':True}) if mode!='inherit' else {}
    if mode!='inherit' and doh_default:
        doh.snapshot(base,category_scope,doh_default);requested['doh_revision']=doh_default
    remaining=[]
    for x in eligible:
        p=whole.get(x['interface'])
        if mode=='inherit': continue
        if p:
            same=(p['preset']==mode or (not p.get('allow_customer_override') and p['preset']=='family' and mode=='security')) and set(cats)<=set(p.get('categories',[])) and all(p.get('category_revisions',{}).get(k)==v for k,v in requested.get('category_revisions',{}).items()) and not p.get('allowed')
            if p.get('allow_customer_override') and (set(cats)!=set(p.get('categories',[])) or p.get('blocked')): same=False
            enhanced=p.get('restrict_doh') and p.get('restrict_dot')
            if same and enhanced: continue
            if not p.get('allow_customer_override'):
                if not same: raise ValueError('Mandatory interface policy on '+x['interface']+' differs from requested protection. No policy changed.')
                raise ValueError('Interface policy on '+x['interface']+' must have enhanced DNS enabled first. No policy changed.')
        remaining.append(x)
    for p in profiles:
        if p['scope']=='peer':
            p['peers']=[x for x in p['peers'] if (x['interface'],x['public_key']) not in keys]
            p['interfaces']=sorted({x['interface'] for x in p['peers']})
    
    if remaining and mode!='inherit':
        match=next((p for p in profiles if p['scope']=='peer' and p['preset']==mode and not p['blocked'] and not p['allowed'] and all(p.get(k)==v for k,v in requested.items()) ),None)
        if match is None:
            names_used={p['name'].casefold() for p in profiles}; title='Customer '+mode.title(); i=1
            while title.casefold() in names_used:
                i+=1;title='Customer '+mode.title()+' '+str(i)
            match={'name':title,'preset':mode,'scope':'peer','interfaces':[],'peers':[],'blocked':[],'allowed':[],**requested};profiles.append(match)
        match['peers']+=remaining;match['interfaces']=sorted({x['interface'] for x in match['peers']})
    profiles=[p for p in profiles if p['scope']=='interface' or p['peers']]
    return normalize({'profiles':profiles},devices) if profiles else []


def same_resolvers(candidate,previous):
    
    
    fields=('port','preset','bind_addresses','blocked','allowed','categories','category_revisions','restrict_doh','doh_revision')
    def signature(rows):
        return [{k:p.get(k) for k in fields} for p in rows]
    return bool(candidate and previous and signature(candidate)==signature(previous))


def delegated_plan(s, data):
    """Called under the host lock; never trust a reseller's supplied addresses.
    Delegate may change only assignments created by the same delegate, and may
    override an interface default only when the administrator permits it.
    """
    owner=data.get('delegate_owner')
    if not isinstance(owner,str) or not re.fullmatch(r'[1-9][0-9]{0,18}',owner):
        raise ValueError('Invalid delegated identity')
    mode=data.get('preset'); peers=data.get('peers')
    cats=data.get('categories',[])
    if (mode not in ('inherit','security','family','custom') or not isinstance(cats,list)
            or any(not isinstance(c,str) or c not in category_scope.CATEGORIES for c in cats)
            or len(cats)!=len(set(cats)) or (mode=='custom' and not cats) or (mode!='custom' and cats)
            or not isinstance(peers,list) or not 1<=len(peers)<=128):
        raise ValueError('Invalid delegated protection selection')
    owners=dict(s.get('delegated_owners',{}))
    for item in peers:
        if not isinstance(item,dict) or not isinstance(item.get('interface'),str) or not isinstance(item.get('public_key'),str):
            raise ValueError('Invalid customer identity')
        iface,key=item['interface'],item['public_key']; identity=iface+'|'+key
        if not peer_scope.KEY.fullmatch(key):raise ValueError('Invalid customer identity')
        if any(p['scope']=='interface' and iface in p['interfaces'] and not p.get('allow_customer_override') for p in s['active']):
            raise ValueError('Interface protection is administrator-managed')
        existing=next((p for p in s['active'] if p['scope']=='peer' and any(x['interface']==iface and x['public_key']==key for x in p['peers'])),None)
        if existing and owners.get(identity)!=owner:
            raise ValueError('Existing customer protection is administrator-managed')
        if mode=='inherit':owners.pop(identity,None)
        else:owners[identity]=owner
    return owners


def auto_assign(s,data, *, delegated_request=False):
    if not master_enabled(s): raise ValueError('Host protection is switched off; ask the administrator to enable it first')
    if s['pending']: raise ValueError('Resolve the current staged deployment first')
    if s['active'] and (s['boot']!=boot_id() or not matches_firewall(s) or s.get('failures')):
        raise RuntimeError('Existing protection is unhealthy; refresh host status first')
    if delegated_request and data.get('delegate_owner') in s.get('delegate_pauses',{}): raise ValueError('Your optional protection is paused')
    delegated=delegated_plan(s,data) if delegated_request else None
    profiles=customer_plan(s['active'],data,base.compatibility(),s.get('doh_default_revision'))
    check_individual_slots(s,profiles)
    if delegated_request:
        live_keys={x['interface']+'|'+x['public_key'] for p in profiles if p['scope']=='peer' for x in p['peers']}
        delegated={k:v for k,v in delegated.items() if k in live_keys}
    if profiles==s['active']:
        for p in profiles: health(p,full=True)
        if profiles: s['last_health']=time.time()
        if not delegated_request and s.get('delegated_owners'):
            save(s)  
        elif delegated_request and delegated!=s.get('delegated_owners',{}): save(s,delegated)
        elif profiles: base.save(s)
        return dict(status(s), assignment='unchanged',client_verified=False)
    persist=s['persist'] if s['active'] else bool(profiles)
    if persist and base.run(['systemctl','is-enabled','--quiet',base.TIMER],check=False).returncode:
        raise RuntimeError('Enable the watchdog timer before using persistent customer protection')
    reuse=same_resolvers(profiles,s['active'])
    prepared=validate(profiles,s['active'],reuse_resolvers=reuse) if profiles else {}
    s['pending']={'id':secrets.token_hex(16),'previous':s['active'],'candidate':profiles,'previous_persist':s['persist'],'deadline':time.time()+300}
    s['boot']=boot_id();save(s)
    try:
        if reuse:
            for p in profiles: health(p,full=True)
            if normalize({'profiles':profiles},base.inventory())!=profiles: raise RuntimeError('Customer inventory changed during assignment')
            base.check_nat_compatibility();apply_rules(profiles)
        else:
            activate(profiles,s['active'],prepared)
        for p in profiles: health(p)
        if profiles and normalize({'profiles':profiles},base.inventory())!=profiles: raise RuntimeError('Customer inventory changed during deployment')
        base.check_nat_compatibility()
        fingerprint=firewall_fingerprint() if profiles else None
        if profiles and not fingerprint: raise RuntimeError('Protection firewall unavailable')
        if time.time()>=s['pending']['deadline']: raise RuntimeError('Automatic assignment exceeded recovery window')
        s.update(active=profiles,pending=None,persist=bool(profiles) and persist,failures=0,message='Customer policy applied automatically; client verification not performed',rule_fingerprint=fingerprint,last_health=time.time() if profiles else 0);save(s, delegated)
    except Exception as exc:
        recover(s,'Automatic customer policy failed: '+str(exc)[:350]+'; rollback attempted');raise
    return dict(status(s),assignment='applied',client_verified=False)


def delegate_switch(s, data):
    owner=data.get('delegate_owner'); enabled=data.get('enabled'); items=data.get('peers')
    if not isinstance(owner,str) or not re.fullmatch(r'[1-9][0-9]{0,18}',owner) or type(enabled) is not bool or not isinstance(items,list) or len(items)>128:
        raise ValueError('Invalid delegated switch request')
    keys=set()
    for item in items:
        if not isinstance(item,dict) or not isinstance(item.get('interface'),str) or not isinstance(item.get('public_key'),str) or not peer_scope.KEY.fullmatch(item['public_key']): raise ValueError('Invalid customer selector')
        keys.add(item['interface']+'|'+item['public_key'])
    if not master_enabled(s) or s['pending'] or (s['active'] and not status(s)['observed']): raise ValueError('Host protection must be enabled and healthy')
    pauses=copy.deepcopy(s.get('delegate_pauses',{})); old=copy.deepcopy(s['active']); owners=dict(s.get('delegated_owners',{}))
    if enabled and owner not in pauses or not enabled and owner in pauses: return status(s)
    if enabled:
        snap=pauses[owner]
        
        
        if not any(v==owner for v in snap['owners'].values()):
            if any(v==owner for v in owners.values()):
                raise ValueError('Workspace assignments changed while paused; review with administrator')
            del pauses[owner]
            s['delegate_pauses']=pauses
            s['message']='Workspace protection enabled; no paused overrides'
            save(s,owners)
            return status(s)
        if old!=snap['after'] or owners!=snap['after_owners']: raise ValueError('Host policy set changed while paused; ask administrator to reconcile')
        required={k for k,v in snap['owners'].items() if v==owner}
        if not required<=keys: raise ValueError('Paused customer ownership or permissions changed')
        if any(p['preset']=='custom' and any(x['interface']+'|'+x['public_key'] in required for x in p.get('peers',[])) for p in snap['before']) and data.get('custom_allowed') is not True: raise ValueError('Custom filtering permission changed')
        candidate=normalize({'profiles':snap['before']},base.compatibility()) if snap['before'] else []
        if candidate!=snap['before']: raise ValueError('Paused configuration changed; review before restoring')
        next_owners=snap['owners'];persist=snap['persist'];del pauses[owner]
    else:
        required={k for k,v in owners.items() if v==owner}
        if not required<=keys: raise ValueError('Owned protection includes unavailable customers; ask administrator to reconcile')
        if not required:
            
            pauses[owner]={'before':[],'owners':{},'after':[],'after_owners':{},'persist':False}
            s['delegate_pauses']=pauses
            s['message']='Workspace protection disabled; no active overrides'
            save(s,owners)
            return status(s)
        candidate=copy.deepcopy(old)
        for p in candidate:
            if p['scope']=='peer':
                p['peers']=[x for x in p['peers'] if x['interface']+'|'+x['public_key'] not in required]
                p['interfaces']=sorted({x['interface'] for x in p['peers']})
        candidate=[p for p in candidate if p['scope']=='interface' or p['peers']]
        candidate=normalize({'profiles':candidate},base.compatibility()) if candidate else []
        next_owners={k:v for k,v in owners.items() if k not in required};persist=s['persist']
        pauses[owner]={'before':old,'owners':owners,'after':candidate,'after_owners':next_owners,'persist':persist}
    check_individual_slots(s,candidate)
    if candidate!=old:
        prepared=validate(candidate,old) if candidate else {}
        s['pending']={'id':secrets.token_hex(16),'previous':old,'candidate':candidate,'previous_persist':s['persist'],'deadline':time.time()+300,'switch_previous_owners':owners}
        save(s,owners)
        try:
            activate(candidate,old,prepared)
            for p in candidate: health(p,full=True)
            if candidate and normalize({'profiles':candidate},base.inventory())!=candidate: raise RuntimeError('Inventory changed during switch')
            fingerprint=firewall_fingerprint() if candidate else None
            if candidate and not fingerprint: raise RuntimeError('Protection table missing')
            if time.time()>=s['pending']['deadline']: raise RuntimeError('Operation exceeded recovery window')
            s.update(active=candidate,pending=None,persist=bool(candidate) and persist,failures=0,rule_fingerprint=fingerprint,last_health=time.time() if candidate else 0)
        except Exception as exc:
            recover(s,'Delegated switch failed: '+str(exc)[:350]);raise
    s['delegate_pauses']=pauses;s['master_armed']=True;s['message']='Optional reseller protection '+('resumed' if enabled else 'paused')
    save(s,next_owners)
    return status(s)



def check_individual_slots(s, profiles):
    reservations=s.get('individual_paused',{})
    if len(profiles)+len(reservations)>len(PORTS):
        raise ValueError('All policy slots are assigned or paused; resume or remove a paused policy first')
    if any(p['name'].casefold() in reservations for p in profiles):
        raise ValueError('A paused policy already uses this name; resume or remove it first')


def individual_policy(s, cmd, data):
    if s['pending']:
        raise ValueError('Resolve the current staged deployment first')
    name=data.get('name')
    if not isinstance(name,str) or not name.strip():
        raise ValueError('Select a policy')
    key=name.strip().casefold()
    snapshots=dict(s.get('individual_paused',{}))
    saved=snapshots.get(key)
    owners=dict(s.get('delegated_owners',{}))
    if cmd=='policy-discard':
        if not saved:
            raise ValueError('Paused policy not found')
        snapshots.pop(key)
        s['individual_paused']=snapshots
        s['message']='Paused policy removed; running protection unchanged'
        save(s,owners)
        return status(s)
    if not master_enabled(s):
        raise ValueError('Turn on host protection before changing an individual policy')
    previous=s['active']
    persist=s['persist']
    if cmd=='policy-pause':
        profile=next((x for x in previous if x['name'].casefold()==key),None)
        if not profile or saved:
            raise ValueError('Active policy not found')
        snapshots[key]={'profile':profile,'persist':persist}
        raw=[x for x in previous if x['name'].casefold()!=key]
    else:
        if not saved:
            raise ValueError('Paused policy not found')
        profile=saved['profile']
        raw=[*previous,profile]
        if not previous:
            persist=bool(saved['persist'])
        snapshots.pop(key)
    reason=individual_policy_reason(s,profile,status(s)['observed'] if s['active'] else False)
    if reason:
        raise ValueError(reason)
    candidate=normalize({'profiles':raw},base.compatibility()) if raw else []
    # All unrelated policies and delegated identities must be retained, allowing only resolver slot renumbering.
    def comparable(row):
        return {k:v for k,v in row.items() if k!='port'}
    if {r['name'].casefold():comparable(r) for r in candidate}!={r['name'].casefold():comparable(r) for r in raw}:
        raise ValueError('Policy dependencies changed; refresh host status and review assignments')
    # Only the resolver slot can change; never silently retarget or update a paused policy.
    if cmd=='policy-resume':
        restored=next(x for x in candidate if x['name'].casefold()==key)
        if {k:v for k,v in restored.items() if k!='port'}!={k:v for k,v in profile.items() if k!='port'}:
            raise ValueError('Paused policy dependencies changed; remove the paused copy and review the saved profile')
    if len({p.get('doh_revision') for p in candidate if p.get('restrict_doh')})>1:
        raise ValueError('Use the same endpoint library for all enhanced profiles on this host')
    prepared=validate(candidate,previous)
    if persist and candidate and base.run(['systemctl','is-enabled','--quiet',base.TIMER],check=False).returncode:
        raise RuntimeError('Enable the watchdog timer before using persistence')
    s['pending']={'id':secrets.token_hex(16),'previous':previous,'candidate':candidate,
                  'previous_persist':s['persist'],'deadline':time.time()+300,'switch_previous_owners':owners}
    s['boot']=boot_id()
    save(s,owners)
    try:
        activate(candidate,previous,prepared)
        finish_automatic(s,candidate,persist,owners=owners,individual_paused=snapshots)
    except Exception as exc:
        recover(s,'Individual policy change failed; rollback attempted: '+str(exc)[:350])
        raise
    return status(s)


def action(cmd,data):
    if cmd=='doh-library-refresh':
        doh.refresh(base,category_scope,sources,load)
        with base.locked(): return status(load())
    
    if cmd=='import-list' and data.get('recommended') is True:
        category=data.get('category')
        if not isinstance(category,str) or category not in category_scope.RECOMMENDED or data.get('mode')!='replace' or 'domains' in data or 'url' in data:
            raise ValueError('Select a built-in list; arbitrary source URLs are not accepted')
        with base.locked():
            if load()['pending']: raise ValueError('Resolve the staged deployment first')
            before=next(x for x in category_scope.catalog(base) if x['id']==category)
        try:
            raw=sources.download(category_scope.RECOMMENDED[category][1], category_scope.MAX_BYTES)
        except (ValueError,OSError) as exc:
            mirror=category_scope.RECOMMENDED_MIRRORS.get(category)
            if not mirror: raise
            try: raw=sources.download(mirror,category_scope.MAX_BYTES)
            except (ValueError,OSError) as mirror_exc:
                raise ValueError(f'Both recommended sources failed. Primary: {str(exc)[:180]}; mirror: {str(mirror_exc)[:180]}. Upload a TXT list manually.') from mirror_exc
        
        with base.locked():
            if load()['pending']: raise ValueError('Resolve the staged deployment first')
            now=next(x for x in category_scope.catalog(base) if x['id']==category)
            if before!=now: raise ValueError('List changed while downloading; review and retry')
            with tempfile.NamedTemporaryFile(dir=base.ROOT) as f:
                f.write(raw);f.flush()
                imported=category_scope.import_list(base,category,f.name)
            return {'ok':True,'version':VERSION,'imported':imported,'category_catalog':category_scope.catalog(base)}
    with base.locked(wait=0.15 if cmd=='status' else 10):
        s=load()
        if cmd=='status': return status(s)
        if cmd=='delegate-switch':
            if data.get('revision')!=s['revision']: raise ValueError('Host changed; refresh before retrying')
            return delegate_switch(s,data)
        if cmd in ('doh-library-save','doh-library-use'):
            if s['pending']: raise ValueError('Resolve the staged deployment first')
            if data.get('revision')!=s['revision']: raise ValueError('Host configuration changed; refresh before retrying')
            if cmd=='doh-library-save': doh.configure(base,category_scope,data)
            else:
                rev=data.get('doh_revision');library=doh.load(base,category_scope)
                if (library['extended'] and not library['feed_hosts']) or (library['extended_ips'] and not library['feed_ips']): raise ValueError('Fetch the selected endpoint feeds first')
                if not rev or rev!=library.get('digest'): raise ValueError('Save or refresh the endpoint library first')
                if any(p.get('restrict_doh') for p in s['active']): raise ValueError('Apply and verify the library with the running protection profiles')
                doh.snapshot(base,category_scope,rev);s['doh_default_revision']=rev;save(s,dict(s.get('delegated_owners',{})))
            return status(s)
        if cmd=='assign-customer': return auto_assign(s,data)
        if cmd=='assign-delegated': return auto_assign(s,data,delegated_request=True)
        if cmd=='import-list':
            if s['pending']: raise ValueError('Resolve the staged deployment first')
            text=data.get('domains')
            if not isinstance(text,str) or not text.strip() or len(text.encode('utf-8'))>category_scope.MAX_BYTES: raise ValueError('Import a domain-only list of up to 16 MiB')
            with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=base.ROOT) as f:
                f.write(text);f.flush()
                imported=category_scope.import_list(base,data.get('category'),f.name,data.get('mode','replace'))
            return {'ok':True,'version':VERSION,'imported':imported,'category_catalog':category_scope.catalog(base)}
        if cmd=='peers':
            name=data.get('interface')
            device=next((d for d in base.inventory() if d['name']==name),None)
            if not device: raise ValueError('Tunnel unavailable')
            peers=peer_scope.inventory(device,base)
            if len(peers)>512: raise ValueError('Too many peers to enumerate safely; use whole-interface protection')
            return {'ok':True,'version':VERSION,'peers':peers}
        if cmd=='watchdog': watchdog(s);return {'ok':True}
        if cmd=='diagnostics':
            report=status(s)
            report['counters']=category_scope.aggregate(base) if report['observed'] else None
            if data.get('verify') is True:
                if not report['observed']: raise ValueError('No healthy running protection profile')
                rows=[]
                for profile in s['active']:
                    try:
                        health(profile,full=True)
                        rows.append({'profile':profile['name'],'passed':True,'detail':'Local blocking, upstream DNS and applicable preset/one local domain sample passed'})
                    except Exception as exc:
                        rows.append({'profile':profile['name'],'passed':False,'detail':str(exc)[:400]})
                report['verification']=rows
                report['client_verified']=False
            name=data.get('profile'); domain=data.get('domain')
            if domain:
                if not isinstance(domain,str) or len(domain)>253: raise ValueError('Enter a valid diagnostic domain')
                domain=domain.strip().lower().rstrip('.')
                if domain not in ('example.com','malware.testcategory.com','nudity.testcategory.com',base.PROBE): domain=base.domain(domain)
                p=next((x for x in s['active'] if x['name']==name),None)
                if not report['observed'] or not p: raise ValueError('Select a running profile')
                old=base.PORT
                try:
                    base.PORT=p['port']; rc,n,raw=base.query('127.0.0.1',domain)
                finally: base.PORT=old
                report['probe']={'domain':domain,'profile':name,'rcode':rc,'answers':n,'result':'zero-address' if rc==0 and base._zero_answer(raw) else 'nxdomain' if rc==3 else 'resolved' if rc==0 and n else 'no-answer'}
            return report
        if data.get('revision')!=s['revision']:
            raise ValueError('Host configuration changed; refresh before retrying')
        if cmd in ('policy-pause','policy-resume','policy-discard'):
            return individual_policy(s,cmd,data)
        if cmd == 'clear-paused':
            if s['pending'] or master_enabled(s): raise ValueError('Protection must be paused')
            if (s.get('paused_config') or {}).get('owners'): raise ValueError('Resume and review delegated assignments first')
            s['paused_config']={'profiles':[], 'persist':False,'owners':{}};s['message']='Paused assignments removed';save(s);return status(s)
        if cmd == 'master-pause':
            if s['pending']: raise ValueError('Resolve the current staged deployment first')
            if s.get('paused_config') is not None: return status(s)
            if s['active'] and not status(s)['observed']: raise ValueError('Running protection is not verified; resolve host health first')
            s['paused_config']={'profiles':s['active'],'persist':s['persist'],'owners':dict(s.get('delegated_owners',{}))}
            s['master_armed']=False
            if s['active']:
                s['pending']={'id':secrets.token_hex(16),'previous':s['active'],'candidate':[], 'previous_persist':False,'deadline':0,'disable':True}
                save(s)
                recover(s,'Protection paused; assignments retained',disable=True)
            else:
                s['message']='Protection paused; assignments retained';save(s)
            return status(s)
        if cmd == 'master-resume':
            if s['pending']: raise ValueError('Resolve the current staged deployment first')
            if master_enabled(s): return status(s)
            snapshot=s.get('paused_config') or {'profiles':[], 'persist':False, 'owners':{}}
            if not snapshot['profiles']:
                s.pop('paused_config',None);s['master_armed']=True;s['message']='Protection enabled; no assigned policies';save(s);return status(s)
            profiles=normalize({'profiles':snapshot['profiles']},base.compatibility())
            if profiles!=snapshot['profiles']: raise ValueError('Paused assignments changed on the host; review targets before resuming')
            prepared=validate(profiles,[])
            if snapshot['persist'] and base.run(['systemctl','is-enabled','--quiet',base.TIMER],check=False).returncode:
                raise RuntimeError('Enable the watchdog before restoring persistent protection')
            s['pending']={'id':secrets.token_hex(16),'previous':[],'candidate':profiles,'previous_persist':False,'deadline':time.time()+300,'master_resume':True}
            s['boot']=boot_id();save(s)
            try:
                activate(profiles,[],prepared)
                finish_automatic(s,profiles,snapshot['persist'],owners=snapshot.get('owners',{}),resume=True)
            except Exception as exc:
                recover(s,'Resume failed; paused assignments retained: '+str(exc)[:350]);raise
            return status(s)
        if cmd in ('prepare','apply'):
            if s['pending']: raise ValueError('Resolve the current staged deployment first')
            if s['active'] and s['boot']!=boot_id(): raise ValueError('Wait for reboot recovery, then refresh')
            profiles=normalize(data,base.compatibility())
            check_individual_slots(s,profiles)
            if len({p.get('doh_revision') for p in profiles if p.get('restrict_doh')})>1:
                raise ValueError('Use the same endpoint library for all enhanced profiles on this host')
            library=doh.load(base,category_scope)
            if library.get('digest') and any(p.get('doh_revision')==library['digest'] for p in profiles) and ((library['extended'] and not library['feed_hosts']) or (library['extended_ips'] and not library['feed_ips'])):
                raise ValueError('Fetch the selected endpoint feeds first')
            if not master_enabled(s):
                
                old=s.get('paused_config') or {}
                
                if old.get('owners') and profiles!=old.get('profiles'):
                    raise ValueError('Paused reseller assignments are present. Resume and review them before editing this host policy set.')
                if cmd=='prepare': return {'ok':True,'version':VERSION,'message':'Paused assignments validated'}
                s['paused_config']={'profiles':profiles,'persist':data.get('persist',False),'owners':old.get('owners',{})}
                s['master_armed']=False;s['message']='Policy assignments saved; global protection remains off';save(s)
                return status(s)
            reuse=same_resolvers(profiles,s['active']) and matches_firewall(s)
            prepared=validate(profiles,s['active'],reuse_resolvers=reuse)
            if data.get('persist',False) and base.run(['systemctl','is-enabled','--quiet',base.TIMER],check=False).returncode:
                raise RuntimeError('Enable the watchdog timer at boot before using persistence')
            if cmd=='prepare': return {'ok':True,'version':VERSION,'message':'Automatic activation prerequisites validated.'}
            s['pending']={'id':secrets.token_hex(16),'previous':s['active'],'candidate':profiles,
                          'previous_persist':s['persist'],'deadline':time.time()+300}
            s['boot']=boot_id();s['master_armed']=True;save(s)
            try:
                if reuse:
                    for p in profiles: health(p,full=True)
                    if normalize({'profiles':profiles},base.inventory())!=profiles:
                        raise RuntimeError('Tunnel or peer inventory changed during activation')
                    base.check_nat_compatibility()
                    apply_rules(profiles)
                else:
                    activate(profiles,s['active'],prepared)
                finish_automatic(s,profiles,data.get('persist',False))
            except Exception as exc:
                recover(s,'Activation failed: '+str(exc)[:450]+'; rollback attempted');raise
        elif cmd in ('confirm','rollback'):
            pending=s['pending']
            if not pending or data.get('pending_id')!=pending['id']: raise ValueError('No matching staged deployment')
            if cmd=='rollback': recover(s,'Administrator rolled back staged changes')
            else:
                if data.get('client_verified') is not True or time.time()>=pending['deadline'] or s['boot']!=boot_id() or s['active']!=pending['candidate']:
                    raise ValueError('Stage expired or not verified; refresh status')
                base.check_nat_compatibility()
                if not matches_firewall(s): raise RuntimeError('Protection rules missing or changed')
                if normalize({'profiles':s['active']},base.inventory()) != s['active']: raise RuntimeError('Tunnel or peer inventory changed; roll back and restage')
                for p in s['active']: health(p,full=True)
                if time.time()>=pending['deadline']: raise ValueError('Stage expired during verification')
                revisions={p.get('doh_revision') for p in s['active'] if p.get('restrict_doh')}
                if len(revisions)==1:
                    s['doh_default_revision']=next(iter(revisions))
                owners=None
                if pending.get('master_resume'):
                    owners=(s.get('paused_config') or {}).get('owners',{})
                    s.pop('paused_config',None);s['master_armed']=True
                s.update(pending=None,failures=0,last_health=time.time(),message='Confirmed by administrator');save(s,owners)
        elif cmd=='disable':
            if s.get('paused_config') is not None: raise ValueError('Use the master control; paused assignments are retained')
            if s['active'] or s['pending']:
                
                pending=s['pending'] or {}
                s['pending']=dict(pending,previous=pending.get('previous',[]),candidate=pending.get('candidate',s['active']),deadline=0,previous_persist=False)
                s['pending']['disable']=True;save(s)
                recover(s,'Protection disabled',disable=True)
        else: raise ValueError('Unknown operation')
        return status(s)


def main():
    try:
        if os.geteuid()!=0: raise RuntimeError('Host root required')
        if len(sys.argv)>=2 and sys.argv[1]=='preflight' and set(sys.argv[2:]) <= {'--network','--runtime'}:
            import adguard_host_preflight as preflight
            report=preflight.report(sys.modules[__name__], network='--network' in sys.argv)
            if '--runtime' in sys.argv:
                if report['ready']:
                    try: detail=smoke_test(); report['checks'].append({'check':'resolver startup test','status':'pass','detail':detail})
                    except Exception as exc:
                        report['ready']=False;report['checks'].append({'check':'resolver startup test','status':'blocked','detail':str(exc)[:700]})
                else: report['checks'].append({'check':'resolver startup test','status':'skipped','detail':'Resolve earlier blockers first'})
            print(json.dumps(report,indent=2));return int(not report['ready'])
        if len(sys.argv)==2 and sys.argv[1]=='firewall-check':
            report=base.firewall_report();print(json.dumps(report,indent=2));return int(not report['compatible'])
        if len(sys.argv)==4 and sys.argv[1]=='set-category-source':
            with base.locked(): print(json.dumps(sources.configure(base,category_scope,sys.argv[2],sys.argv[3])))
            return 0
        if len(sys.argv)==2 and sys.argv[1]=='refresh-doh-library':
            doh.refresh(base,category_scope,sources,load,scheduled=True);return 0
        if len(sys.argv)==2 and sys.argv[1]=='refresh-category-sources':
            report=sources.refresh(base,category_scope);print(json.dumps(report));return int(any('error' in item for item in report.values()))
        if len(sys.argv)==4 and sys.argv[1]=='import-category':
            with base.locked(): print(json.dumps(category_scope.import_list(base,sys.argv[2],sys.argv[3])))
            return 0
        cmd=sys.argv[1] if len(sys.argv)==2 else ''
        data=json.load(sys.stdin) if cmd not in ('status','watchdog') else {}
        print(json.dumps(action(cmd,data)));return 0
    except base.HostBusy as exc:
        print(json.dumps({'ok':False,'version':VERSION,'code':'host_busy','error':str(exc)}));return 1
    except Exception as exc:
        print(json.dumps({'ok':False,'version':VERSION,'error':str(exc)[:700]}));return 1

if __name__=='__main__': sys.exit(main())
