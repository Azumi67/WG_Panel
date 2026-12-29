import argparse
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METHODS = {'get', 'post', 'put', 'patch', 'delete', 'route'}


def declared_routes(path, receiver):
    tree = ast.parse(path.read_text())
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in fn.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            if not isinstance(dec.func.value, ast.Name) or dec.func.value.id != receiver or dec.func.attr not in METHODS:
                continue
            if not dec.args or not isinstance(dec.args[0], ast.Constant):
                raise ValueError(f'Nonliteral route in {path.name}:{fn.lineno}')
            verbs = [dec.func.attr] if dec.func.attr != 'route' else next((ast.literal_eval(k.value) for k in dec.keywords if k.arg == 'methods'), ['GET'])
            guards = [ast.unparse(d) for d in fn.decorator_list if d is not dec]
            for verb in verbs:
                yield dict(path=dec.args[0].value, method=verb.lower(), handler=fn.name, guards=guards, source=str(path.relative_to(ROOT)))


def registry_contract():
    """Derive literal registry bindings and decorators without importing Flask."""
    handlers = {}
    for path in [ROOT/'app.py', *sorted((ROOT/'routes').glob('*.py'))]:
        tree = ast.parse(path.read_text())
        candidates = tree.body if path.name == 'app.py' else [fn for builder in tree.body if isinstance(builder, ast.FunctionDef) and builder.name == 'build_routes' for fn in builder.body]
        for fn in candidates:
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                handlers.setdefault(fn.name, []).append([ast.unparse(d) for d in fn.decorator_list])
    rows = []
    registry = ast.parse((ROOT/'routes/registry.py').read_text())
    for stmt in registry.body[0].body:
        call = stmt.value
        binding = call.args[0]
        rule = call.func
        name = ast.literal_eval(binding.slice)
        if not (isinstance(binding, ast.Subscript) and isinstance(binding.value, ast.Name)
                and binding.value.id == 'views' and isinstance(rule.func, ast.Attribute)
                and rule.func.attr in METHODS):
            raise ValueError('Unreviewed route registration')
        matches = handlers.get(name, [])
        if len(matches) != 1:
            raise ValueError('Ambiguous route handler: '+name)
        rows.append(dict(path=ast.literal_eval(rule.args[0]),method=rule.func.attr,
                         handler=name,guards=matches[0],
                         options={k.arg:ast.literal_eval(k.value) for k in rule.keywords}))
    return rows


def inventory():
    native = []
    for row in registry_contract():
        verbs = row['options'].get('methods', ['GET']) if row['method']=='route' else [row['method']]
        for verb in verbs:
            native.append(dict(path=row['path'], method=verb.lower(), handler=row['handler'], guards=row['guards'], source='routes/registry.py'))
    # Both files register on the same prefixed content protection blueprint.
    for name in ('content_protection.py', 'adguard_policy_definitions.py'):
        for row in declared_routes(ROOT/'routes'/name, 'bp'):
            native.append(dict(row, path='/api/content-protection'+row['path']))
    for path in sorted((ROOT/'panel_operations').glob('*.py')):
        for receiver in ('bp','profile_bp'):
            native.extend(declared_routes(path, receiver))
    for path in sorted((ROOT/'reseller_portal').glob('*.py')):
        native.extend(declared_routes(path, 'bp'))
    node = list(declared_routes(ROOT/'agent/node_agent.py', 'app'))
    return native, node


def normalize(rule):
    params = []
    def replace(match):
        converter, name = match.groups()
        schema = {'type':'integer'} if converter == 'int' else {'type':'string'}
        if converter and converter.startswith('any('):
            schema['enum'] = [x.strip().strip('\"\'') for x in converter[4:-1].split(',')]
        params.append(dict(name=name, **{'in':'path'}, required=True, schema=schema, description='URL path value; follow the Flask converter and encode reserved characters.'))
        return '{'+name+'}'
    return re.sub(r'<(?:([^<>]+?):)?([A-Za-z_][A-Za-z0-9_]*)>', replace, rule), params


def security(row, node):
    guards = row['guards']
    if node:
        if 'require_api_key' not in guards:
            raise ValueError('Unreviewed node route: '+row['path'])
        return [{'NodeBearer':[]},{'NodeHeader':[]}]
    # setup checks administrator identity inline, rather than via a decorator.
    if row['source']=='routes/content_protection.py' and row['handler']=='setup':
        return [{'SessionCookie':[]}]
    if any(x in guards for x in ('require_api_key','require_api_key_or_login')):
        return [{'PanelBearer':[]},{'PanelHeader':[]},{'SessionCookie':[]}]
    if any(x in guards for x in ('login_required','admin_required','admin')) or any(x.startswith('member(') for x in guards):
        return [{'SessionCookie':[]}]
    if row['path'].startswith(('/api/u/','/u/','/s/','/r/')) and '<token>' in row['path']:
        return []
    if row['path'] in ('/login','/register','/register/twofa_begin','/register/twofa_confirm'):
        return []
    return None


def protocol_body(node=False):
    props = {'generation':{'type':'string','enum':['2.0','3.1']},'action':{'type':'string','enum':['prepare','verify','remove']+([] if node else ['rollback']),'default':'prepare'},'confirmed':{'type':'boolean','enum':[True]}}
    if not node:
        props.update(node_id={'type':'integer','nullable':True},password={'type':'string','format':'password','writeOnly':True})
    return {'type':'object','required':['generation','confirmed'],'properties':props}


def awg_body(node=False):
    actions=['create','start','stop','restart','delete','adopt','peer_list','peer_add','peer_remove','diagnostics']
    if not node:actions+=['boot_enable','boot_disable','edit_egress','edit_settings']
    props={'action':{'type':'string','enum':actions},'name':{'type':'string','pattern':'^awg[a-z0-9_-]{1,11}$'},'confirmed':{'type':'boolean','enum':[True]},'address':{'type':'string','example':'10.80.0.1/24'},'port':{'type':'integer','minimum':1024,'maximum':65535},'keys':{'type':'array','items':{'type':'string'}},'key':{'type':'string'},'egress':{'type':'string'},'settings':{'type':'object','additionalProperties':True}}
    if node:props['managed']={'type':'boolean'}
    else:props.update(node_id={'type':'integer','nullable':True},password={'type':'string','format':'password','writeOnly':True})
    return {'type':'object','required':['action','name','confirmed'],'properties':props}


def build(rows,node=False):
    paths={}; undocumented=[]
    for row in sorted(rows,key=lambda x:(x['path'],x['method'],x['handler'])):
        rule=row['path']; method=row['method']; path,params=normalize(rule)
        guards=security(row,node)
        if guards is None:
            undocumented.append(row);continue
        
        canonical=re.sub(r'\{[^}]+\}','{}',path)
        existing=next((k for k in paths if re.sub(r'\{[^}]+\}','{}',k)==canonical),None)
        if existing and existing!=path:
            if method in paths[existing]:
                undocumented.append(row);continue
            for param, name in zip(params, re.findall(r'\{([^}]+)\}', existing)):
                param['name']=name
            path=existing
        if method in paths.get(path,{}):
            undocumented.append(row);continue
        op={'operationId':row['handler']+'_'+method+'_'+str(len(paths)), 'summary':row['handler'].replace('_',' ').capitalize(), 'description':'Source-derived route inventory. Request and response shapes are not fully specified unless explicitly shown; do not generate production clients from unreviewed shapes.', 'security':guards,'x-flask-rule':rule,'x-source-guards':row['guards'],'x-contract-level':'route-inventory','responses':{'default':{'description':'Response varies by handler and application state.'}}}
        if params:op['parameters']=params
        if not node and guards and method not in ('get','head','options'):
            op.setdefault('parameters',[]).append({'name':'X-CSRFToken','in':'header','required':False,'schema':{'type':'string'},'description':'Required for browser-session writes. Bearer-only routes may not require it; AWG maintenance always requires a session and CSRF.'})
        body=None
        if not node and rule=='/api/content-protection/operations':
            op['description']='Administrator browser session only. Queue state is separate from confirmed host state. Do not retry an uncertain operation using a different ID.'
            if method=='get':
                op['parameters']=[{'name':'node','in':'query','schema':{'type':'string'},'description':'Host selector: local or node ID.'},{'name':'id','in':'query','schema':{'type':'string'},'description':'Original operation ID, when known.'}]
                op['responses']={'200':{'description':'Operation status and worker readiness; no-store.'}}
            else:
                body={'type':'object','required':['id','host','action','payload'],'additionalProperties':False,'properties':{'id':{'type':'string'},'host':{'type':'string'},'action':{'type':'string','enum':['apply','master-pause','master-resume','disable','rollback','confirm','clear-paused','policy-pause','policy-resume','policy-discard']},'payload':{'type':'object','additionalProperties':True}}}
                op['responses']={'202':{'description':'Accepted into the worker queue; not confirmation of protection.'},'400':{'description':'Invalid request or CSRF.'},'403':{'description':'Administrator session required.'},'409':{'description':'Conflicting operation.'},'503':{'description':'Worker unavailable.'}}
                op['description']+=' Action-specific payload is internal. Remove policy uses an audited removal intent and confirmed host result before deleting the saved definition.'
                for param in op.get('parameters',[]):
                    if param['name']=='X-CSRFToken':param['required']=True
        elif not node and rule=='/api/peer/<int:pid>/shortlink':
            op['description']='Retrieve or restore the existing peer public link without rotation. Treat the URL and token as credentials. POST may supply expected_public_key and expected_iface_id to recover a stale numeric ID only if both uniquely match an owned inventory record.'
            if method=='post':
                op['requestBody']={'required':False,'content':{'application/json':{'schema':{'type':'object','properties':{'expected_public_key':{'type':'string','maxLength':128},'expected_iface_id':{'type':'integer','minimum':1}}}}}}
            op['responses']={'200':{'description':'Existing or restored private link (no-store).'},'404':{'description':'Peer not found or inventory changed.'},'503':{'description':'Link could not be restored.'}}
        elif not node and rule=='/api/subscriptions/<int:sid>/shortlink':
            op['description']='Retrieve or restore the existing subscription link and configuration URL. Existing tokens are not rotated. Treat URLs and tokens as credentials.'
            op['responses']={'200':{'description':'Existing or restored url, config_url and token (no-store).'},'404':{'description':'Subscription not found.'},'503':{'description':'Link could not be restored.'}}
        elif method=='post' and rule in ('/api/settings/protocols/prepare','/api/system/protocols/prepare'):
            body=protocol_body(node); op['responses']={'202':{'description':'Maintenance accepted; poll protocol status.'},'400':{'description':'Invalid request or CSRF.'},'401':{'description':'Authentication required.'},'403':{'description':'Authorization denied.'},'409':{'description':'Maintenance unavailable or conflicting.'},'429':{'description':'Request budget exceeded.'},'502':{'description':'Node unavailable.'}}
            op['description']='Prepare installs and verifies. Controller prepare/remove/rollback require administrator password; verify does not. Node rollback is not exposed.'
        elif method=='get' and rule in ('/api/settings/awg-interfaces','/api/system/awg-interfaces'):
            op['description']='Read interface inventory, or the last 100 lines of an owned AWG interface journal. The journal option is read-only and requires the same privileged authentication as inventory.'
            op.setdefault('parameters',[]).append({'name':'journal','in':'query','required':False,'schema':{'type':'string','pattern':'^awg[a-z0-9_-]{1,11}$'}})
            if not node:op['parameters'].append({'name':'node_id','in':'query','required':False,'schema':{'type':'string','example':'local'}})
            op['responses']={'200':{'description':'Interface inventory or name and journal.'},'400':{'description':'Invalid interface/server name.'},'401':{'description':'Authentication required.'},'403':{'description':'Authorization denied.'},'409':{'description':'Journal unavailable or unsafe.'},'502':{'description':'Node unavailable.'}}
        elif method=='get' and rule in ('/api/backup/full','/api/backup/db','/api/backup/settings'):
            op['description']='Administrator backup export. A configured external backup password is required. The ZIP contains an authenticated AES-256-GCM envelope.'
            op.setdefault('parameters',[]).append({'name':'X-Backup-Require-Encryption','in':'header','required':False,'schema':{'type':'string','enum':['1']}})
            op['responses']={'200':{'description':'Backup archive. The encryption header describes its format.','headers':{'X-Backup-Encryption':{'schema':{'type':'string','enum':['aes-256-gcm']}}},'content':{'application/zip':{'schema':{'type':'string','format':'binary'}}}},'409':{'description':'Encryption required but password absent.'},'503':{'description':'Backup password or storage unavailable.'}}
        elif method=='post' and rule=='/api/backup/encryption/setup':
            op['description']='Initialize a backup password once. Requires HTTPS, an administrator session, CSRF, matching backup passwords, and the current administrator password. Existing password files cannot be overwritten.'
            for param in op.get('parameters',[]):
                if param['name']=='X-CSRFToken':param['required']=True
            body={'type':'object','required':['password','confirmation','current'],'properties':{name:{'type':'string','format':'password','writeOnly':True,'maxLength':1024} for name in ('password','confirmation','current')}}
            op['responses']={'200':{'description':'Encryption enabled.'},'400':{'description':'Invalid request or CSRF.'},'403':{'description':'HTTPS or administrator authentication required.'},'409':{'description':'Password exists or secure storage unavailable.'},'429':{'description':'Security request budget exceeded.'}}
        elif method=='get' and rule=='/api/backup/status':
            op['description']='Read backup timestamps, or use restore=latest, restore=history or a restore reference to read managed PostgreSQL operation status. Restore queries require an administrator session; API keys alone are not accepted.'
            op.setdefault('parameters',[]).append({'name':'restore','in':'query','required':False,'schema':{'type':'string','example':'history'}})
        elif method=='post' and rule in ('/api/settings/awg-interfaces','/api/system/awg-interfaces'):
            body=awg_body(node);op['description']='Interface lifecycle. Create needs address and port; edit_settings needs settings; controller delete needs administrator password. Remote settings and boot control remain restricted.'
            op['responses']={'200':{'description':'Interface operation result.'},'400':{'description':'Invalid input or CSRF.'},'401':{'description':'Authentication required.'},'403':{'description':'Authorization denied.'},'409':{'description':'Interface operation rejected.'},'502':{'description':'Node unavailable.'}}
        elif method=='post' and rule=='/api/system/awg-customers':
            body={'type':'object','required':['action'],'properties':{'action':{'type':'string','enum':['catalog','locate','inventory','counters','available_ips','add','enable','disable','delete','receipt','outage_checkpoint','outage_status','outage_grant']},'iface':{'type':'string'},'public_key':{'type':'string'},'host_cidr':{'type':'string'},'operation_id':{'type':'string','pattern':'^[0-9a-f]{32}$'},'digest':{'type':'string','pattern':'^[0-9a-f]{64}$'}},'additionalProperties':True}
            op['description']='Internal controller transport; do not use as a customer API. Mutations need a unique operation_id and peer identity; receipts and outage grants have additional action-specific requirements. Remote customer support is opt-in.'
            op['responses']={'200':{'description':'Action result.'},'400':{'description':'Invalid request.'},'401':{'description':'Unauthorized.'},'404':{'description':'Peer not found.'},'409':{'description':'State unavailable or conflicting.'}}
        elif not node and method=='post' and rule in ('/resellers/api/security-alerts','/resellers/api/purchase-alerts','/r/api/notifications'):
            id_type={'type':'string','maxLength':100} if rule.endswith('security-alerts') else {'type':'integer','minimum':1,'format':'int64'}
            id_list={'type':'array','maxItems':50,'items':id_type}
            fields={'ids':id_list,'unread':{'type':'boolean','default':False,'description':'True restores unread status; false acknowledges the supplied IDs.'}}
            if rule.endswith('purchase-alerts'):
                fields['commerce_ids']=id_list
            if rule=='/r/api/notifications':
                fields['through']={'type':'integer','minimum':0,'format':'int64','description':'Alternative to IDs: acknowledge owned notices through this cursor. Cannot be combined with unread=true.'}
            body={'type':'object','properties':fields}
            if rule.endswith('security-alerts'):body['required']=['ids']
            op['description']='Browser-session notification read state. Requests are scoped to the current authorized viewer; unknown or out-of-scope IDs cannot alter another account. Opening the inbox does not acknowledge everything: the UI submits substantially visible rows. Restore unread with unread=true. Existing retention and pagination rules apply.'
            if rule!='/r/api/notifications':op['description']+=' Administrator session required.'
            else:op['description']+=' Reseller session required.'
            for param in op.get('parameters',[]):
                if param['name']=='X-CSRFToken':param['required']=True
            op['responses']={'200':{'description':'Saved viewer state.'},'400':{'description':'Invalid input or CSRF.'},'403':{'description':'Authorization denied.'},'409':{'description':'Viewer or account changed.'}}
        elif not node and (method,rule) in {
            ('post','/api/peers'),('post','/api/peers/bulk'),('put','/api/peer/<int:pid>'),
            ('post','/api/subscriptions'),('put','/api/subscriptions/<int:sid>')}:
            fields={k:{'type':'integer','minimum':0,'maximum':100000,'description':'Configured Mbps; zero means no customer cap at this level.'} for k in ('qos_down','qos_up')}
            body={'type':'object','properties':fields,'additionalProperties':True,
                  'oneOf':[{'not':{'anyOf':[{'required':['qos_down']},{'required':['qos_up']}]}},{'required':['qos_down','qos_up']}]}
            op['description']='QoS fields reviewed; other request fields vary by operation and are not exhaustively typed. Supply both rates or omit both. Requires globally enabled QoS, local connections and an administrator session or a named controller with the corresponding write scope. A saved rate is not proof of kernel enforcement. Legacy keys cannot write rates.'
        elif not node and method=='get' and rule=='/api/get-interfaces':
            op['description']='Discover global QoS availability and local interface eligibility before showing customer speed controls.'
            op['responses']={'200':{'description':'Interface catalog; additional fields omitted from schema.','content':{'application/json':{'schema':{'type':'object','properties':{'qos_enabled':{'type':'boolean'},'interfaces':{'type':'array','items':{'type':'object','properties':{'id':{'type':'integer'},'name':{'type':'string'},'node_id':{'type':'integer','nullable':True},'qos_available':{'type':'boolean'}},'additionalProperties':True}}}}}}}}
        if body:op['requestBody']={'required':True,'content':{'application/json':{'schema':body}}};op['x-contract-level']='qos-fields-reviewed' if 'qos_down' in body.get('properties',{}) else 'request-fields-reviewed'
        paths.setdefault(path,{})[method]=op
    schemes=({'NodeBearer':{'type':'http','scheme':'bearer'},'NodeHeader':{'type':'apiKey','in':'header','name':'X-API-KEY'}} if node else {'PanelBearer':{'type':'http','scheme':'bearer'},'PanelHeader':{'type':'apiKey','in':'header','name':'X-API-KEY'},'SessionCookie':{'type':'apiKey','in':'cookie','name':'session'}})
    return {'openapi':'3.0.3','info':{'title':'WG Panel Node API' if node else 'WG Panel Native and Workspace Route Reference','version':(ROOT/'VERSION').read_text().strip(),'description':'Internal route inventory, not a fully typed stable API. See the Developer API section in README.en.md and the in-panel API Docs for authentication, scope, limitations and reviewed examples. All literal declarations are retained in route-inventory.json; ambiguous paths and unresolved guards are excluded from this OpenAPI view.'},'servers':[{'url':'/'}],'paths':paths,'components':{'securitySchemes':schemes},'x-unrepresented-routes':undocumented}


def files():
    native,node=inventory()
    return {'native.json':build(native),'node.json':build(node,True),'route-inventory.json':{'native_and_workspace':native,'node':node}}


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
    for name,value in files().items():
        path=ROOT/'static/openapi'/name; data=json.dumps(value,indent=2,ensure_ascii=False)+'\n'
        if args.check:
            if path.read_text()!=data:raise SystemExit('API reference drift: '+name)
        else:path.write_text(data)
