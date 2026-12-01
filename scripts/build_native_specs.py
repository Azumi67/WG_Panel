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


def inventory():
    native = []
    for row in json.loads((ROOT/'tests/native_route_contract.json').read_text()):
        verbs = row['options'].get('methods', ['GET']) if row['method']=='route' else [row['method']]
        for verb in verbs:
            native.append(dict(path=row['path'], method=verb.lower(), handler=row['handler'], guards=row['guards'], source='routes/registry.py'))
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
        # OpenAPI cannot represent competing templated path patterns. Retain all exact Flask rules in the inventory.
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
        if method=='post' and rule in ('/api/settings/protocols/prepare','/api/system/protocols/prepare'):
            body=protocol_body(node); op['responses']={'202':{'description':'Maintenance accepted; poll protocol status.'},'400':{'description':'Invalid request or CSRF.'},'401':{'description':'Authentication required.'},'403':{'description':'Authorization denied.'},'409':{'description':'Maintenance unavailable or conflicting.'},'429':{'description':'Request budget exceeded.'},'502':{'description':'Node unavailable.'}}
            op['description']='Prepare installs and verifies. Controller prepare/remove/rollback require administrator password; verify does not. Node rollback is not exposed.'
        elif method=='get' and rule in ('/api/settings/awg-interfaces','/api/system/awg-interfaces'):
            op['description']='Read interface inventory, or the last 100 lines of an owned AWG interface journal. The journal option is read-only and requires the same privileged authentication as inventory.'
            op.setdefault('parameters',[]).append({'name':'journal','in':'query','required':False,'schema':{'type':'string','pattern':'^awg[a-z0-9_-]{1,11}$'}})
            if not node:op['parameters'].append({'name':'node_id','in':'query','required':False,'schema':{'type':'string','example':'local'}})
            op['responses']={'200':{'description':'Interface inventory or name and journal.'},'400':{'description':'Invalid interface/server name.'},'401':{'description':'Authentication required.'},'403':{'description':'Authorization denied.'},'409':{'description':'Journal unavailable or unsafe.'},'502':{'description':'Node unavailable.'}}
        elif method=='get' and rule in ('/api/backup/full','/api/backup/db','/api/backup/settings'):
            op['description']='Administrator backup export. With a configured external backup password, the ZIP contains an authenticated AES-256-GCM envelope. Otherwise legacy local plaintext export is allowed unless encryption is required. Telegram delivery requires encryption.'
            op.setdefault('parameters',[]).append({'name':'X-Backup-Require-Encryption','in':'header','required':False,'schema':{'type':'string','enum':['1']}})
            op['responses']={'200':{'description':'Backup archive. The encryption header describes its format.','headers':{'X-Backup-Encryption':{'schema':{'type':'string','enum':['aes-256-gcm','none']}}},'content':{'application/zip':{'schema':{'type':'string','format':'binary'}}}},'409':{'description':'Encryption required but password absent.'},'503':{'description':'Backup password or storage unavailable.'}}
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
        if body:op['requestBody']={'required':True,'content':{'application/json':{'schema':body}}};op['x-contract-level']='request-fields-reviewed'
        paths.setdefault(path,{})[method]=op
    schemes=({'NodeBearer':{'type':'http','scheme':'bearer'},'NodeHeader':{'type':'apiKey','in':'header','name':'X-API-KEY'}} if node else {'PanelBearer':{'type':'http','scheme':'bearer'},'PanelHeader':{'type':'apiKey','in':'header','name':'X-API-KEY'},'SessionCookie':{'type':'apiKey','in':'cookie','name':'session'}})
    return {'openapi':'3.0.3','info':{'title':'WG Panel Node API' if node else 'WG Panel Native and Workspace Route Reference','version':(ROOT/'VERSION').read_text().strip(),'description':'Internal route inventory, not a fully typed stable API. See API.md for authentication, scope, limitations and reviewed examples. All literal declarations are retained in route-inventory.json; ambiguous paths and unresolved guards are excluded from this OpenAPI view.'},'servers':[{'url':'/'}],'paths':paths,'components':{'securitySchemes':schemes},'x-unrepresented-routes':undocumented}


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
