"""Account-scoped saved filtering templates for the existing V5 host engine.

Templates are immutable definitions, expanded to a validated snapshot at enqueue.
They do not grant host access, replace mandatory protection or create persistent
network membership. Removing a template never changes deployed protection.
"""
import re
import secrets

from flask import abort, current_app, g, request, session
from models import db
from .models import Account, Setting
from . import service as s
from routes.adguard_policy_definitions import clean_definition, definition_revision


GRANT = 'manage_content_protection'
CUSTOM_GRANT = 'manage_custom_content_protection'
BUILTINS = {'adult', 'malware', 'phishing', 'gambling', 'social', 'ads'}
MAX_TEMPLATES = 50


def permitted(account, preset=None):
    grants = account.spec.get('permissions', [])
    return (GRANT in grants and account.spec.get('content_protection', 'none') == 'none'
            and (preset != 'custom' or CUSTOM_GRANT in grants))


def validate_definition(account, data):
    value = clean_definition(data)
    if not permitted(account, value['preset']):
        raise ValueError('This protection profile is not permitted by your current plan.')
    if not set(value['categories']) <= BUILTINS:
        raise ValueError('Reseller templates may use only approved built-in filter categories.')
    return value


def prefix(account):
    return f'ag9:r:{account.id}:'


def template_key(account, ident):
    if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{32}', ident):
        raise ValueError('Invalid saved protection template.')
    return prefix(account) + ident


def resolve(account, ident):
    row = db.session.get(Setting, template_key(account, ident))
    if not row:
        raise ValueError('This saved protection template is unavailable. Reopen the selector.')
    return validate_definition(account, row.value)


def expand_creation(account, options):
    result = dict(options)
    ident = result.pop('rp_protection_definition', None)
    if ident not in (None, ''):
        value = resolve(account, ident)
        result.update(rp_protection_preset=value['preset'], rp_protection_categories=','.join(value['categories']))
    return result


def expand_batch(account, data):
    if not isinstance(data, dict):
        raise ValueError('Invalid protection operation.')
    result = dict(data)
    ident = result.pop('definition', None)
    if ident not in (None, ''):
        value = resolve(account, ident)
        result.update(preset=value['preset'], categories=value['categories'])
    return result


def rows_for(account):
    rows = Setting.query.filter(Setting.key.startswith(prefix(account), autoescape=True)).order_by(Setting.key).limit(MAX_TEMPLATES + 1).all()
    if len(rows) > MAX_TEMPLATES:
        raise ValueError('Saved protection template limit exceeded.')
    return rows


def register(bp, member):
    @bp.route('/r/api/adguard/templates', methods=['GET', 'POST'])
    @member(GRANT)
    def protection_templates():
        if request.method == 'GET':
            if not permitted(g.reseller):
                return {'ok': True, 'templates': [], 'managed': True}
            output = []
            for row in rows_for(g.reseller):
                try:
                    value = validate_definition(g.reseller, row.value)
                except ValueError:
                    continue
                output.append(dict(value, id=row.key[len(prefix(g.reseller)):]))
            from .adguard_membership import summaries
            membership = summaries(g.reseller, {x['id']: x for x in output}) if request.args.get('membership') == '1' else None
            for item in output:
                item['revision'] = definition_revision(item)
                item['membership'] = None if membership is None else membership.get(item['id'], {'configurations': 0, 'targets': [], 'partial': 0, 'outdated': 0})
            return {'ok': True, 'templates': sorted(output, key=lambda x: x['name'].casefold())}
        current_app.extensions['csrf'].protect()
        if request.content_length is None or request.content_length > 8192:
            abort(413)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        
        acc = db.session.get(Account, g.reseller.id, populate_existing=True, with_for_update=True)
        if (not acc or not s.active(acc) or not acc.spec.get('panel_access')
                or session.get('rp_version') != acc.session_version
                or session.get('rp_until', 0) < s.now().timestamp() or not permitted(acc)):
            abort(403)
        action = data.get('action', 'create')
        if action not in ('create', 'update', 'delete'):
            abort(400)
        if action == 'delete':
            row = db.session.get(Setting, template_key(acc, data.get('id')))
            if row:
                db.session.delete(row)
                s.audit('reseller:'+str(acc.id), 'adguard_template_removed', 'Saved definition removed; live assignments unchanged.')
            db.session.commit()
            return {'ok': True}
        value = validate_definition(acc, data)
        rows = rows_for(acc)
        if action == 'update':
            ident = data.get('id')
            row = db.session.get(Setting, template_key(acc, ident))
            if not row or data.get('revision') != definition_revision(row.value):
                return {'error': 'Template changed or was removed. Refresh before editing.'}, 409
            if any(other.key != row.key and str(other.value.get('name', '')).casefold() == value['name'].casefold() for other in rows if isinstance(other.value, dict)):
                return {'error': 'A template with this name already exists.'}, 409
            row.value = value
            s.audit('reseller:'+str(acc.id), 'adguard_template_updated', 'Definition revised; existing protection unchanged until reapplied.')
            db.session.commit()
            return {'ok': True, 'template': dict(value, id=ident, revision=definition_revision(value))}
        if len(rows) >= MAX_TEMPLATES:
            return {'error': 'At most 50 saved protection templates are allowed.'}, 409
        if any(isinstance(row.value, dict) and str(row.value.get('name', '')).casefold() == value['name'].casefold() for row in rows):
            return {'error': 'A template with this name already exists.'}, 409
        ident = secrets.token_hex(16)
        db.session.add(Setting(key=template_key(acc, ident), value=value))
        s.audit('reseller:'+str(acc.id), 'adguard_template_created', 'Saved filter definition created.')
        db.session.commit()
        return {'ok': True, 'template': dict(value, id=ident)}, 201
