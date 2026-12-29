"""Saved host-specific policy definitions, deliberately separate from live rules.
No peer keys, host credentials or firewall state are written by this module.
"""
import hashlib
import json
import re
from flask import abort, current_app, jsonify, request, session
from sqlalchemy.exc import IntegrityError
from auth import admin_required
from models import db


def clean_definition(data):
    if not isinstance(data, dict):
        raise ValueError('Invalid policy definition.')
    name = data.get('name')
    preset = data.get('preset')
    categories = data.get('categories', [])
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 60 or any(ord(c) < 32 for c in name):
        raise ValueError('Enter a policy name of 1–60 characters.')
    if preset not in ('security', 'family', 'custom'):
        raise ValueError('Choose a supported profile.')
    if not isinstance(categories, list) or len(categories) > 24 or any(not isinstance(c, str) or not (c in ('adult','malware','phishing','gambling','social','ads') or (len(c)<=45 and re.fullmatch(r'user-[a-z0-9]+(?:-[a-z0-9]+)*',c))) for c in categories):
        raise ValueError('Invalid blocklist selection.')
    if len(set(categories)) != len(categories) or (preset == 'custom') != bool(categories):
        raise ValueError('Custom requires at least one distinct blocklist; other profiles use their built-in filters.')
    return dict(name=name.strip(), preset=preset, categories=categories)



def definition_revision(definition):
    value = clean_definition(definition)
    value['categories'] = sorted(value['categories'])
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def verify_removal_definition(host, intent, *, delete=False):
    """Compare the exact saved definition before host I/O and again after confirmation."""
    from reseller_portal.models import Setting
    ident = hashlib.sha256(intent['name'].casefold().encode()).hexdigest()[:48]
    key = 'ag8:def:' + host + ':' + ident
    row = db.session.get(Setting, key, with_for_update=delete, populate_existing=True)
    expected = intent['definition']
    if row is None:
        if expected is not None and not delete:
            raise ValueError('Saved policy changed. Refresh before removing it.')
        return
    if expected is None or expected['id'] != ident or expected['revision'] != definition_revision(row.value):
        raise ValueError('Saved policy changed. Refresh before removing it.')
    if delete:
        db.session.delete(row)
        db.session.commit()


def resolve_creation_definition(items, ident, revision):
    """Resolve a host-specific saved definition against every actual saved target.

    This is a validated snapshot, not an enduring live policy membership. Do not
    fall back to another profile if the record was removed or its filters changed.
    """
    from reseller_portal.models import Setting
    if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{48}', ident) or not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{64}', revision):
        raise ValueError('Invalid saved policy selection.')
    hosts = {str(item['node']) for item in items}
    if not hosts:
        raise ValueError('No saved tunnel configurations.')
    selected = None
    for host in sorted(hosts):
        row = db.session.get(Setting, 'ag8:def:' + host + ':' + ident)
        if row is None:
            raise ValueError('The selected definition is not saved on every target host. Add an identical definition on each host or select another profile.')
        value = clean_definition(row.value)
        if definition_revision(value) != revision:
            raise ValueError('The saved definition changed. Reopen the policy selector before applying it.')
        if len(value['categories']) > 18:
            raise ValueError('Automatic customer assignment supports at most 18 filter lists.')
        selected = value
    return selected['preset'], selected['categories']


def creation_selection(items, data, *, preset_key='preset', categories_key='categories', definition_key='definition', revision_key='definition_revision'):
    ident = data.get(definition_key)
    revision = data.get(revision_key)
    if ident or revision:
        return resolve_creation_definition(items, ident, revision)
    return data.get(preset_key), data.get(categories_key, [])


def register(bp):
    @bp.get('/creation-definitions')
    @admin_required
    def creation_definitions():
        if session.get('rp_id'):
            abort(403)
        from reseller_portal.models import Setting
        from models import Node
        host = request.args.get('node', 'all')
        if host not in ('all', 'local') and not re.fullmatch(r'[1-9][0-9]{0,9}', host):
            abort(400)
        hosts = {'local': 'Local server'}
        hosts.update({str(n.id): n.name for n in Node.query.filter_by(enabled=True).all()})
        if host != 'all' and host not in hosts:
            abort(404)
        prefix = 'ag8:def:' if host == 'all' else 'ag8:def:' + host + ':'
        rows = Setting.query.filter(Setting.key.startswith(prefix, autoescape=True)).order_by(Setting.key).limit(5001).all()
        if len(rows) > 5000:
            return jsonify(ok=False, error='Too many saved definitions; select a specific host.'), 409
        choices = {}
        for row in rows:
            parts = row.key.split(':')
            if len(parts) != 4 or parts[2] not in hosts or not re.fullmatch(r'[0-9a-f]{48}', parts[3]):
                continue
            try:
                value = clean_definition(row.value)
                if len(value['categories']) > 18:
                    continue
                rev = definition_revision(value)
            except ValueError:
                continue
            item = choices.setdefault((parts[3], rev), dict(value, id=parts[3], revision=rev, hosts=[]))
            item['hosts'].append({'id': parts[2], 'name': hosts[parts[2]]})
        return jsonify(ok=True, definitions=sorted(choices.values(), key=lambda x: (x['name'].casefold(), x['revision'])))

    @bp.route('/policy-definitions', methods=['GET', 'POST'])
    @admin_required
    def policy_definitions():
        if session.get('rp_id'):
            abort(403)
        from reseller_portal.models import Setting
        host = request.args.get('node', 'local')
        if host != 'local':
            if not re.fullmatch(r'[1-9][0-9]{0,9}', host):
                abort(400)
            model = current_app.extensions['content_protection_nodes']['model']
            if not model.query.filter_by(id=int(host)).first():
                abort(404)
        prefix = 'ag8:def:' + host + ':'
        if request.method == 'GET':
            rows = Setting.query.filter(Setting.key.startswith(prefix, autoescape=True)).order_by(Setting.key).limit(201).all()
            if len(rows) > 200:
                return jsonify(ok=False, error='Saved definition limit exceeded.'), 409
            return jsonify(ok=True, definitions=[dict(r.value, id=r.key[len(prefix):], revision=definition_revision(r.value)) for r in rows])
        current_app.extensions['csrf'].protect()
        if request.content_length is None or request.content_length > 8192:
            abort(413)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        action = data.get('action', 'create')
        if action not in ('create', 'update', 'delete'):
            abort(400)
        if action == 'delete':
            ident = data.get('id')
            if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{48}', ident):
                abort(400)
            row = db.session.get(Setting, prefix + ident, with_for_update=True, populate_existing=True)
            if row:
                if 'revision' in data and data['revision'] != definition_revision(row.value):
                    return jsonify(ok=False,error='Definition changed. Refresh before removing.'),409
                db.session.delete(row)
                db.session.commit()
            return jsonify(ok=True)
        try:
            definition = clean_definition(data)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        if action == 'update':
            ident = data.get('id')
            if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{48}', ident):
                abort(400)
            row = db.session.get(Setting, prefix + ident, with_for_update=True, populate_existing=True)
            if not row or data.get('revision') != definition_revision(row.value):
                return jsonify(ok=False,error='Definition changed. Refresh before editing.'),409
            if definition['name'] != row.value['name']:
                return jsonify(ok=False,error='Definition name is fixed to preserve cross-host identity.'),409
            row.value = definition
            db.session.commit()
            return jsonify(ok=True,definition=dict(definition,id=ident,revision=definition_revision(definition)))
        if Setting.query.filter(Setting.key.startswith(prefix, autoescape=True)).count() >= 200:
            return jsonify(ok=False, error='At most 200 saved definitions per server.'), 409
        ident = hashlib.sha256(definition['name'].casefold().encode()).hexdigest()[:48]
        db.session.add(Setting(key=prefix + ident, value=definition))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return jsonify(ok=False, error='A saved definition with this name already exists.'), 409
        return jsonify(ok=True, definition=dict(definition, id=ident)), 201
