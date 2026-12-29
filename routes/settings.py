def build_routes(*,
    Path,
    TEMPLATE_SETTINGS_FILE,
    _int_or_none,
    _is_https,
    _load_panel_settings,
    _load_presets,
    _load_runtime,
    _load_template_settings,
    _panel_base,
    _panel_timezone,
    _panel_timezone_name,
    _public_ipv4,
    _render_peer_template_preview,
    _save_panel_settings,
    _save_presets,
    _save_runtime,
    _save_template_settings,
    _valid_timezone_name,
    admin_required,
    app,
    csrf,
    current_app,
    current_user,
    datetime,
    jsonify,
    login_required,
    logpanel_action,
    now_ts,
    node_get,
    node_post,
    os,
    render_template,
    request,
    require_api_key_or_login,
    signal,
    subprocess,
    threading,
    time,
    timezone,
):

    @login_required
    @admin_required
    def runtime_get():
        saved = _load_runtime() or {}
        port_env = os.getenv('PORT')
        eff = {
            'bind':    os.getenv('BIND') or '',
            'port':    int(port_env) if (port_env and port_env.isdigit()) else None,
            'workers': _int_or_none(os.getenv('WORKERS')),
            'threads': _int_or_none(os.getenv('THREADS')),
            'timeout': _int_or_none(os.getenv('TIMEOUT')),
            'graceful_timeout': _int_or_none(os.getenv('GRACEFUL_TIMEOUT')),
            'loglevel': (os.getenv('LOGLEVEL') or '').lower() or None,
        }
        return jsonify(saved=saved, effective=eff, requires_restart=True)

    @login_required
    @admin_required
    def api_panel_restart():
        svc = os.getenv("PANEL_SERVICE_NAME", "wg-panel.service")

        try:
            try:
                next_base = _panel_base()
            except Exception:
                next_base = None

            current_app.logger.warning(
                "panel_restart requested by user=%s ip=%s service=%s next_base=%r",
                getattr(current_user, "username", "?"),
                request.remote_addr,
                svc,
                next_base,
            )

            docker_mode = str(os.getenv("DOCKER_MODE") or "").strip().lower() in {
                "1", "true", "yes", "on"
            } or Path("/.dockerenv").exists()

            if docker_mode:

                def _restart_container_process():
                    time.sleep(0.8)
                    os.kill(os.getpid(), signal.SIGTERM)

                threading.Thread(
                    target=_restart_container_process,
                    name="panel-container-restart",
                    daemon=True,
                ).start()
                return jsonify(
                    ok=True,
                    restarting=True,
                    service="docker-container",
                    next_url=next_base,
                )

            subprocess.Popen(["systemctl", "restart", svc])

            return jsonify(ok=True, restarting=True, service=svc, next_url=next_base)
        except Exception as e:
            current_app.logger.exception("panel_restart failed: %s", e)
            return jsonify(error=str(e)), 500

    @csrf.exempt
    @login_required
    @admin_required
    def runtime_post():
        data = request.get_json(silent=True) or {}
        cur  = _load_runtime() or {}
        new  = dict(cur)

        current_app.logger.debug(
            "runtime_post called by user=%s ip=%s payload=%r current=%r",
            getattr(current_user, "username", "?"),
            request.remote_addr,
            data,
            cur,
        )

        def as_int_or_none(val):
            try:
                return int(val)
            except Exception:
                return None

        try:
            if 'bind' in data and isinstance(data.get('bind'), str):
                raw_bind = data['bind']
                new['bind'] = raw_bind.strip() or (cur.get('bind') or '0.0.0.0')
                current_app.logger.debug("runtime_post bind field raw=%r resolved=%r", raw_bind, new['bind'])

            if 'port' in data and data['port'] is not None:
                raw_port = data['port']
                p = as_int_or_none(raw_port)
                if p is None:
                    raise ValueError(f"port must be a number (got {raw_port!r})")
                new['port'] = p
                current_app.logger.debug("runtime_post port field raw=%r int=%r", raw_port, p)

                b = (new.get('bind') or cur.get('bind') or os.getenv('BIND') or '0.0.0.0').strip()
                if ':' in b:
                    host, _sep, _old = b.rpartition(':')
                    host = host or '0.0.0.0'
                    new['bind'] = f'{host}:{new["port"]}'
                else:
                    new['bind'] = b
                current_app.logger.debug("runtime_post normalized bind=%r", new['bind'])

            if 'workers' in data and data['workers'] is not None:
                new['workers'] = as_int_or_none(data['workers']) or 0
            if 'threads' in data and data['threads'] is not None:
                new['threads'] = as_int_or_none(data['threads']) or 4
            if 'timeout' in data and data['timeout'] is not None:
                new['timeout'] = as_int_or_none(data['timeout']) or 60
            if 'graceful_timeout' in data and data['graceful_timeout'] is not None:
                new['graceful_timeout'] = as_int_or_none(data['graceful_timeout']) or 30
            if 'loglevel' in data and data['loglevel']:
                ll_raw = str(data['loglevel']).strip().lower()
                new['loglevel'] = ll_raw
                current_app.logger.debug("runtime_post loglevel raw=%r normalized=%r", data['loglevel'], ll_raw)

            if 'ssl_certfile' in data and data['ssl_certfile']:
                new['ssl_certfile'] = data['ssl_certfile'].strip()
            if 'ssl_keyfile' in data and data['ssl_keyfile']:
                new['ssl_keyfile'] = data['ssl_keyfile'].strip()

            current_app.logger.debug("runtime_post final new config=%r", new)

            _save_runtime(new)
            current_app.logger.info(
                "runtime_saved user=%s ip=%s from=%s to=%s",
                getattr(current_user, 'username', '?'),
                request.remote_addr,
                cur,
                new,
            )
            return jsonify(ok=True, saved=new, requires_restart=True)

        except Exception as exc:
            current_app.logger.warning(
                "runtime_post failed user=%s ip=%s error=%s payload=%r partial_new=%r",
                getattr(current_user, "username", "?"),
                request.remote_addr,
                exc,
                data,
                new,
                exc_info=True,
            )
            return jsonify(error=str(exc)), 400

    @login_required
    def settings_page():
        if request.args.get('tab') == 'amneziawg':
            from flask import redirect, url_for
            return redirect(url_for('amneziawg_page'))
        from reseller_portal.qos import settings_context
        return render_template('settings.html',speed_panel=settings_context())

    @login_required
    @admin_required
    def adguard_page():
        from flask import session, abort
        if session.get('rp_id'):
            abort(403)
        return render_template('adguard.html')

    @login_required
    @admin_required
    def amneziawg_page():
        from agent.protocols import capabilities
        from models import Node
        nodes = Node.query.filter_by(enabled=True).order_by(Node.name).all()
        return render_template('amneziawg.html', protocol_inventory=capabilities(), protocol_nodes=nodes)

    def audit_awg(action, details):
        try:
            logpanel_action('awg_'+action, details)
        except Exception:
            current_app.logger.warning('Could not persist AWG audit event: %s', action)

    def protocol_target(value):
        from models import Node, db
        if value is None or value == 'local':
            return None
        if isinstance(value,bool) or not str(value).isascii() or not str(value).isdigit() or len(str(value))>9:
            raise ValueError('Select a valid server.')
        node = db.session.get(Node,int(value))
        if not node or not node.enabled:
            raise ValueError('The selected Node is not enabled.')
        return node

    @login_required
    @admin_required
    def protocol_status():
        from agent.protocols import web_status
        import requests
        try:
            target = protocol_target(request.args.get('node_id'))
            if target is None:
                result = web_status()
            else:
                result = node_get(target,'/api/system/protocols',timeout=8)
                if not isinstance(result,dict) or result.get('ok') is not True:
                    raise RuntimeError('Node protocol inventory is unavailable.')
        except ValueError as exc:
            return jsonify(ok=False,message=str(exc)),400
        except (requests.RequestException,RuntimeError,OSError):
            return jsonify(ok=False,message='Node unavailable or running an older agent. Update the Node Agent and retry.'),502
        return jsonify(dict(result,ok=True)), 200, {'Cache-Control':'no-store'}

    @login_required
    @admin_required
    def protocol_prepare():
        from agent.protocols import enqueue, RELEASES
        from flask_wtf.csrf import validate_csrf
        from wtforms.validators import ValidationError
        from models import AdminAccount, db
        from reseller_portal.request_guard import reserve
        from hashlib import sha256
        try:
            validate_csrf(request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token'))
        except ValidationError:
            return jsonify(ok=False,message='Refresh the page and try again.'),400
        data = request.get_json(silent=True)
        if not isinstance(data,dict) or data.get('generation') not in tuple(RELEASES) or data.get('confirmed') is not True or data.get('action','prepare') not in ('prepare','verify','remove','rollback'):
            return jsonify(ok=False,message='Select a generation and confirm preparation.'),400
        actor = current_user.username
        if data.get('action','prepare') in ('prepare','remove','rollback'):
            password = data.get('password')
            if not isinstance(password,str) or not password or len(password)>1024:
                return jsonify(ok=False,message='Enter your administrator password.'),400
            identity = sha256((request.remote_addr or '?').encode()).hexdigest()
            db.session.rollback()
            if not reserve([('admin-security-ip:'+identity,25,900)]):
                return jsonify(ok=False,message='Too many security requests. Try again in 15 minutes.'),429
            account = AdminAccount.query.filter_by(username=actor).first()
            if not account or not account.verify_pw(password):
                return jsonify(ok=False,message='Administrator password is incorrect.'),403
        db.session.rollback()
        import requests
        try:
            target = protocol_target(data.get('node_id'))
            action = data.get('action','prepare')
            if target is None:
                result = enqueue(data['generation'],verify=action=='verify',remove=action=='remove',replace=False,rollback=action=='rollback')
            else:
                if action in ('replace','rollback'):
                    return jsonify(ok=False,message='Runtime replacement is local only.'),400
                result = node_post(target,'/api/system/protocols/prepare',{'generation':data['generation'],'action':action,'confirmed':True},timeout=35)
                if not isinstance(result,dict) or result.get('ok') is not True:
                    raise RuntimeError('Node did not accept the request.')
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else 502
            return jsonify(ok=False,message='Node rejected the operation. Check its current status, version and journal.'),409 if status==409 else 502
        except requests.RequestException:
            return jsonify(ok=False,message='Node response unavailable. Refresh its status before trying again.'),502
        except (RuntimeError, ValueError, OSError) as exc:
            return jsonify(ok=False,message=str(exc) if isinstance(exc,(RuntimeError,ValueError)) else 'Preparation unavailable. Check the server logs.'),409
        current_app.logger.info('Protocol operation requested by administrator %s: %s %s on %s',actor,action,data['generation'],data.get('node_id') or 'local')
        audit_awg('runtime_'+action, 'server='+str(target.id if target else 'local')+'; generation='+data['generation']+'; state=accepted')
        return jsonify(dict(result,ok=True)),202

    @login_required
    @admin_required
    def awg_interfaces():
        from agent.awg_interfaces import status, mutate, service_journal, name_of
        from flask_wtf.csrf import validate_csrf
        from wtforms.validators import ValidationError
        from models import AdminAccount, db
        from panel_core.remote_awg import enabled as remote_awg_enabled, CAPABILITY
        from panel_core.awg_runtime import register_local, is_awg_iface
        from reseller_portal.request_guard import reserve
        from hashlib import sha256
        import requests
        try:
            if request.method == 'GET':
                target = protocol_target(request.args.get('node_id'))
                journal = request.args.get('journal')
                if journal is not None:
                    name = name_of(journal)
                    result = service_journal(name) if target is None else node_get(target,'/api/system/awg-interfaces?journal='+name,timeout=12)
                    if not isinstance(result,dict) or result.get('name') != name or not isinstance(result.get('journal'),str):
                        raise RuntimeError('Interface journal unavailable. Update the Node Agent if needed.')
                    return jsonify(ok=True,name=name,journal=result['journal'][-32000:]),200,{'Cache-Control':'no-store'}
                if target is None:
                    register_local()
                result = status() if target is None else node_get(target,'/api/system/awg-interfaces',timeout=12)
                if target is None:
                    from panel_core.awg_delete import annotate_inventory
                    annotate_inventory(result)
            else:
                try:
                    validate_csrf(request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token'))
                except ValidationError:
                    return jsonify(ok=False,message='Refresh the page and retry.'),400
                data = request.get_json(silent=True)
                if not isinstance(data,dict) or data.get('action') not in ('create','start','stop','restart','delete','adopt','peer_list','peer_add','peer_remove','boot_enable','boot_disable','edit_egress','edit_settings','diagnostics') or data.get('confirmed') is not True:
                    return jsonify(ok=False,message='Confirm a valid interface operation.'),400
                actor = current_user.username
                if data['action'] == 'delete':
                    password = data.get('password')
                    if not isinstance(password,str) or not 0 < len(password) <= 1024:
                        return jsonify(ok=False,message='Enter your administrator password to delete the interface.'),400
                    identity = sha256((request.remote_addr or '?').encode()).hexdigest()
                    db.session.rollback()
                    if not reserve([('admin-security-ip:'+identity,25,900)]):
                        return jsonify(ok=False,message='Too many security requests. Try again later.'),429
                    account = AdminAccount.query.filter_by(username=actor).first()
                    if not account or not account.verify_pw(password):
                        return jsonify(ok=False,message='Administrator password is incorrect.'),403
                db.session.rollback()
                target = protocol_target(data.get('node_id'))
                payload = {key:data[key] for key in ('action','name','address','port','confirmed','keys','key','egress','settings') if key in data}
                if target is not None and payload['action'] in ('boot_enable','boot_disable','edit_egress','edit_settings'):
                    return jsonify(ok=False,message='This setting is currently local only.'),400
                if data.get('customer_interface') is True and payload['action'] == 'create' and target is not None and not remote_awg_enabled(target):
                    raise RuntimeError('Remote AWG customer management is not enabled.')
                if target is not None and payload['action'] in ('create','adopt'):
                    if remote_awg_enabled(target):
                        cap = node_get(target, '/api/system/awg-customers', timeout=8)
                        if cap.get('controller_capability') != CAPABILITY or cap.get('pilot_enabled') is not True:
                            raise RuntimeError('Update and enable the remote AWG node agent first.')
                        if payload['action'] == 'create':
                            payload['managed'] = True
                    elif payload['action'] == 'adopt':
                        raise RuntimeError('Remote AWG controller access is disabled.')
                if target is not None and payload['action'] == 'delete':
                    from models import InterfaceConfig
                    if InterfaceConfig.query.filter_by(node_id=target.id, name=f'n{target.id}:'+str(payload.get('name'))).first() is not None:
                        raise RuntimeError('Remove the remote interface mirror and its assignments through coordinated maintenance before deletion.')
                if target is None:
                    from models import InterfaceConfig, Peer
                    from panel_core.interface_lock import interface_lock
                    from agent.awg_interfaces import name_of
                    name = name_of(payload.get('name'))
                    from panel_core.awg_delete import deletion_guard
                    from contextlib import nullcontext
                    with (deletion_guard() if payload['action']=='delete' else nullcontext()), interface_lock(os.path.join(app.instance_path,'locks'),name,timeout=15):
                        return _local_awg_operation(payload, actor, InterfaceConfig, Peer, db, mutate, register_local, is_awg_iface)
                else:
                    result = node_post(target,'/api/system/awg-interfaces',payload,timeout=50)
                if payload['action'] != 'peer_list':
                    current_app.logger.info('AWG interface operation by administrator %s: %s on %s',actor,payload['action'],data.get('node_id') or 'local')
            if not isinstance(result,dict) or result.get('ok',True) is not True:
                raise RuntimeError('Server did not accept the interface request.')
            if request.method == 'POST' and payload['action'] not in ('peer_list','diagnostics'):
                from agent.awg_interfaces import name_of
                audit_awg('interface_'+payload['action'], 'server='+str(target.id)+'; interface='+name_of(payload.get('name'))+'; state=completed')
            if target is not None:
                result['controller_enabled'] = False
                if remote_awg_enabled(target):
                    try:
                        cap = node_get(target, '/api/system/awg-customers', timeout=6)
                        result['controller_enabled'] = cap.get('controller_capability') == CAPABILITY and cap.get('pilot_enabled') is True
                    except Exception:
                        pass
            return jsonify(dict(result,ok=True)),200,{'Cache-Control':'no-store'}
        except ValueError as exc:
            return jsonify(ok=False,message=str(exc)),400
        except requests.RequestException:
            return jsonify(ok=False,message='Node unavailable or rejected the operation. Refresh status and inspect its journal before retrying.'),502
        except (RuntimeError,OSError,subprocess.SubprocessError) as exc:
            return jsonify(ok=False,message=str(exc) if isinstance(exc,RuntimeError) else 'Interface operation unavailable. Check the server journal.'),409

    def _local_awg_operation(payload, actor, InterfaceConfig, Peer, db, mutate, register_local, is_awg_iface):
        from panel_core.awg_runtime import catalog_lock, runtime_lock
        name = payload['name']
        with catalog_lock(), runtime_lock(name):
            row = InterfaceConfig.query.filter_by(name=name).first()
            if payload['action'] == 'create':
                if row:
                    raise RuntimeError('An interface with this name already exists in the panel.')
                payload['managed'] = True
            if payload['action'] == 'adopt' and row and not is_awg_iface(row):
                raise RuntimeError('An existing database interface uses this name.')
            if payload['action'] == 'delete' and row and not is_awg_iface(row):
                raise RuntimeError('The database interface is not a managed AWG interface.')
            if payload['action'] == 'edit_settings':
                if not row or not is_awg_iface(row):
                    raise RuntimeError('Managed interface not registered.')
                if Peer.query.filter_by(iface_id=row.id).first():
                    raise RuntimeError('Remove all panel peers and subscriptions before editing protocol parameters.')
            if payload['action'] == 'delete' and row and is_awg_iface(row):
                from panel_core.awg_delete import prepare_catalog_delete
                finalize = prepare_catalog_delete(row)
                result = mutate(payload, finalize=finalize)
            else:
                result = mutate(payload)
            if payload['action'] in ('create','adopt'):
                register_local()
        if not isinstance(result,dict) or result.get('ok',True) is not True:
            raise RuntimeError('Server did not accept the interface request.')
        from panel_core.awg_delete import annotate_inventory
        annotate_inventory(result)
        if payload['action'] != 'peer_list':
            current_app.logger.info('AWG interface operation by administrator %s: %s on local',actor,payload['action'])
        if payload['action'] not in ('peer_list','diagnostics'):
            audit_awg('interface_'+payload['action'], 'server=local; interface='+name+'; state=completed')
        return jsonify(dict(result,ok=True)),200,{'Cache-Control':'no-store'}

    @login_required
    def api_settings():

        if request.method == 'GET':
            s = _load_panel_settings() or {}
            xfp = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
            detected_https = bool(_is_https())
            certp = (s.get("tls_cert_path") or "").strip()
            keyp  = (s.get("tls_key_path")  or "").strip()
            tls_cert_exists = bool(certp and os.path.isfile(certp))
            tls_key_exists  = bool(keyp and os.path.isfile(keyp))
            tls_effective   = bool(getattr(app, "_tls_enabled_effective", False))

            domain = (s.get('domain') or '').strip()
            if not domain:
                try:
                    from urllib.parse import urlparse
                    env_panel = (os.getenv('PANEL') or '').strip()
                    if env_panel:
                        domain = (urlparse(env_panel).hostname or '').strip() or domain
                except Exception:
                    pass
                if not domain:
                    domain = (request.host or '').split(':', 1)[0].strip()

            def _to_int(v):
                try:
                    if v is None or v == "":
                        return None
                    return int(v)
                except Exception:
                    return None

            s_out = dict(s)
            s_out["http_port"] = _to_int(s.get("http_port"))
            s_out["https_port"] = _to_int(s.get("https_port"))

            return jsonify({
            **s_out,
            "tls_enabled": bool(s.get("tls_enabled")),
            "tls_effective": tls_effective,
            "tls_cert_exists": tls_cert_exists,
            "tls_key_exists": tls_key_exists,
            "domain": domain,
            "current_scheme": "https" if detected_https else "http",
            "cookie_secure": bool(app.config.get("SESSION_COOKIE_SECURE", False)),
            "detected_https": bool(detected_https),
         })


        data = request.get_json(silent=True) or {}
        cur = _load_panel_settings() or {}

        def _port(v):
            if v in (None, ""):
                return None
            try:
                i = int(v)
            except Exception:
                return None
            return i if 1 <= i <= 65535 else None

        tls_enabled = bool(data.get("tls_enabled", False))
        domain      = (data.get("domain") or "").strip()

        force_https = bool(data.get("force_https_redirect", False))
        hsts        = bool(data.get("hsts", False))
        requested_timezone = (
            data.get("timezone")
            if "timezone" in data
            else cur.get("timezone")
            )

        panel_timezone = _valid_timezone_name(
            requested_timezone
        )

        if not panel_timezone:
            return jsonify(
                ok=False,
                error="invalid_timezone",
                message=(
                "Timezone must be a valid "
                "IANA timezone such as "
                "Asia/Tehran or Europe/Amsterdam."
                ),
            ), 400

        if not tls_enabled:
            force_https = False
            hsts = False

        http_port  = _port(data.get("http_port"))
        https_port = _port(data.get("https_port"))


        if tls_enabled and https_port is None:
            https_port = _port(cur.get("https_port"))
        if (not tls_enabled) and http_port is None:
            http_port = _port(cur.get("http_port"))

        tls_cert_path = (cur.get("tls_cert_path") or "").strip()
        tls_key_path  = (cur.get("tls_key_path")  or "").strip()

        payload = {
            "tls_enabled": tls_enabled,
            "domain": domain,
            "force_https_redirect": force_https,
            "hsts": hsts,
            "http_port": http_port,
            "https_port": https_port,
            "tls_cert_path": tls_cert_path,
            "tls_key_path": tls_key_path,
            "timezone": panel_timezone,
        }

        _save_panel_settings(payload)

        try:
            xfp = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            serving_https = (xfp == "https") or bool(request.is_secure)
            if serving_https:
                app.config.update(
                    SESSION_COOKIE_SECURE=True,
                    REMEMBER_COOKIE_SECURE=True,
                    SESSION_COOKIE_SAMESITE="Lax",
                )
        except Exception:
            pass

        try:
            next_url = _panel_base()
        except Exception:
            next_url = None

        return jsonify(ok=True, settings=payload, next_url=next_url, requires_restart=False)

    @require_api_key_or_login
    def api_timezone():
        tz_name = _panel_timezone_name()
        tz = _panel_timezone()

        now_utc = datetime.now(
            timezone.utc
        )

        now_local = now_utc.astimezone(
            tz
        )

        return jsonify(
            ok=True,
            timezone=tz_name,
            server_epoch=now_ts(),
            utc_now=now_utc.isoformat(
                timespec="seconds"
            ).replace(
                "+00:00",
                "Z",
            ),
            local_now=now_local.isoformat(
                timespec="seconds"
            ),
            utc_offset=now_local.strftime(
                "%z"
            ),
        )

    @login_required
    def template_settings_get():
        return jsonify(_load_template_settings())

    @login_required
    def template_settings_post():
        from panel_operations.templates import validate
        import fcntl
        lock_path = TEMPLATE_SETTINGS_FILE + '.lock'
        os.makedirs(app.instance_path, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                cur = validate(request.get_json(silent=True), _load_template_settings())
            except (ValueError, TypeError) as exc:
                return jsonify(error=str(exc)), 400
            _save_template_settings(cur)
        return jsonify(ok=True, settings=cur)

    @login_required
    def preview_template(name):
        return _render_peer_template_preview(name, _load_template_settings())

    @require_api_key_or_login
    def endpoint_presets():
        if request.method == 'GET':
            return jsonify(presets=_load_presets(), public_ipv4=_public_ipv4())

        if request.method == 'POST':
            data = request.get_json(silent=True) or {}
            host = (data.get('host') or '').strip()
            port = int(data.get('port') or 0)
            label = (data.get('label') or '').strip() or f"{host}:{port}"
            if not host or port <= 0:
                return jsonify(error='host and port required'), 400
            presets = _load_presets()
            updated = False
            for p in presets:
                if p.get('host') == host and int(p.get('port') or 0) == port:
                    p.update({'label': label}); updated = True; break
            if not updated:
                presets.append({'label': label, 'host': host, 'port': port})
            _save_presets(presets)
            return jsonify(success=True, presets=presets)

        data = request.get_json(silent=True) or {}
        host = (data.get('host') or '').strip()
        port = int(data.get('port') or 0)
        presets = [p for p in _load_presets() if not (p.get('host') == host and int(p.get('port') or 0) == port)]
        _save_presets(presets)
        return jsonify(success=True, presets=presets)

    return {
        'runtime_get': runtime_get,
        'api_panel_restart': api_panel_restart,
        'runtime_post': runtime_post,
        'settings_page': settings_page,
        'adguard_page': adguard_page,
        'amneziawg_page': amneziawg_page,
        'protocol_status': protocol_status,
        'protocol_prepare': protocol_prepare,
        'awg_interfaces': awg_interfaces,
        'api_settings': api_settings,
        'api_timezone': api_timezone,
        'template_settings_get': template_settings_get,
        'template_settings_post': template_settings_post,
        'preview_template': preview_template,
        'endpoint_presets': endpoint_presets,
    }
