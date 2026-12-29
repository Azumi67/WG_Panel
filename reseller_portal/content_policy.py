"""Optional plan-level *provisioning prerequisite*, not a claim of continuous filtering.
All host controls remain administrator-only. New resources inherit a confirmed
whole-interface profile, so creating a peer does not edit the firewall.
"""
from urllib.parse import urlsplit

PRESETS = ('none','security','family')


def parse(value):
    if not isinstance(value,str) or value not in PRESETS:
        raise ValueError('Choose a supported content-protection requirement.')
    return value


def required(spec):
    return parse((spec or {}).get('content_protection','none'))


def covers(status, name, preset):
    if not isinstance(status,dict) or status.get('version')!=5 or status.get('peer_scopes') is not True or status.get('category_scopes') is not True:
        return False
    if status.get('ok') is not True or status.get('ready') is not True or status.get('observed') is not True or status.get('pending_until') is not None:
        return False
    device = next((d for d in status.get('devices',[]) if d.get('name')==name),None)
    if not device:
        return False
    for p in status.get('profiles',[]):
        if p.get('scope')!='interface' or p.get('allow_customer_override') or p.get('peers') or name not in p.get('interfaces',[]):
            continue
        if p.get('preset') not in ('security','family') or (preset=='family' and p['preset']!='family'):
            continue
        if device in p.get('devices',[]):
            return True
    return False


def host_status(node_id):
    from flask import current_app
    from routes.content_protection import _local
    if not node_id:
        return _local('status',{},timeout=12)
    ext=current_app.extensions['content_protection_nodes']
    node=ext['model'].query.filter_by(id=node_id,enabled=True).first()
    if not node or urlsplit(node.base_url).scheme!='https':
        return None
    return ext['get'](node,'/api/content-protection/status',timeout=6)


def check(spec, interface_ids, *, lookup=None, probe=None):
    preset=required(spec)
    if preset=='none':
        return
    if lookup is None:
        from models import db, InterfaceConfig
        lookup=lambda i: db.session.get(InterfaceConfig,i)
    probe=probe or host_status
    by_host={}
    for i in sorted(set(interface_ids)):
        iface=lookup(i)
        if not iface or i not in spec.get('interfaces',[]):
            raise ValueError('An assigned protection interface is unavailable.')
        host=iface.node_id or None
        if host not in by_host:
            if len(by_host)>=8:
                raise ValueError('Protection readiness can be checked on at most eight hosts per request. Create smaller batches.')
            try:
                by_host[host]=probe(host)
            except Exception:
                raise ValueError('Required content protection could not be verified. Ask your administrator to check the selected server.') from None
        name=iface.name.split(':',1)[-1] if host else iface.name
        if not covers(by_host[host], name, preset):
            raise ValueError('Required content protection is not confirmed on every selected interface. Ask your administrator to check protection before creating customers.')
