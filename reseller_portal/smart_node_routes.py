import secrets
from flask import abort, g, redirect, render_template, request, url_for, jsonify
from . import service as s
from .smart_node import recommend


def register(bp, admin, member):
    def payload(allowed=None):
        protocol=request.args.get('protocol','wireguard')
        rows=recommend(protocol,allowed,include_local=True)
        
        result=jsonify(rows=[{**row,'occupancy':round(float(row['occupancy'])*100,1)} for row in rows],protocol=protocol)
        result.headers['Cache-Control']='no-store'
        return result

    @bp.get('/resellers/smart-node/candidates')
    @admin
    def admin_candidates():
        return payload()

    @bp.get('/r/smart-node/candidates')
    @member('create')
    def member_candidates():
        if not ({'peers','subscriptions'} & set(g.reseller.spec['permissions'])):abort(403)
        s.require_active(g.reseller)
        return payload(g.reseller.spec['interfaces'])

    @bp.get('/resellers/smart-node')
    @admin
    def admin_smart_node():
        protocol = request.args.get('protocol', 'wireguard')
        rows = recommend(protocol)
        return render_template('reseller/smart_node.html', rows=rows, protocol=protocol,
                               tenant_smart=False, section='nodes', HAS_NODES=True)

    @bp.route('/r/smart-node', methods=['GET', 'POST'])
    @member('create')
    def reseller_smart_node():
        account = g.reseller
        if 'peers' not in account.spec['permissions']:
            abort(403)
        s.require_active(account)
        protocol = request.form.get('protocol', 'wireguard') if request.method == 'POST' else request.args.get('protocol', 'wireguard')
        rows = recommend(protocol, account.spec['interfaces'])
        if request.method == 'POST':
            
            
            if not rows or rows[0]['id'] != request.form.get('iface_id', type=int):
                raise ValueError('The recommendation changed. Reopen Smart Node and review the current target.')
            from .management import validate_options
            from .provision_queue import submit_web
            opts = {key:request.form.get(key, '') for key in ('name','data_limit_value','data_limit_unit','time_limit_days')}
            validate_options(account, opts)
            response, status = submit_web(account, dict(section='peers', action='create', interfaces=[rows[0]['id']], options=opts, count=1))
            if status != 202:
                raise ValueError(response['error'])
            return redirect(response['operation']['status_url'], code=303)
        return render_template('reseller/smart_node.html', rows=rows, protocol=protocol,
                               tenant_smart=True, reseller_mode=True, account=account, section='peers',
                               nonce=secrets.token_hex(16), HAS_NODES=False, HAS_SETTINGS=False)
