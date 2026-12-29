import os

def bind_effective_dns(_panel_context):
    def _effective_dns(peer):
        return (peer.dns or getattr(peer.iface, 'dns', None) or _panel_context._panel_default_dns())

    return {
        '_effective_dns': _effective_dns,
    }


def bind_application_log_paths(_panel_context):
    def _application_log_paths():
        return [('panel', _panel_context.Path(_panel_context.APP_LOG_FILE))] + [(role, _panel_context.Path(_panel_context.app.instance_path)/('worker-'+role+'.log')) for role in _panel_context._WORKER_LOG_ROLES]


    def _utc_log_formatter(pattern: str) -> _panel_context.logging.Formatter:
        formatter = _panel_context.logging.Formatter(
            pattern,
            datefmt='%Y-%m-%dT%H:%M:%SZ',
        )
        formatter.converter = _panel_context.time.gmtime
        from panel_core.log_redaction import RedactingFormatter
        return RedactingFormatter(formatter)

    return {
        '_application_log_paths': _application_log_paths,
        '_utc_log_formatter': _utc_log_formatter,
    }


def bind_unhandled(_panel_context):
    @_panel_context.app.errorhandler(Exception)
    def _unhandled(e):
        if isinstance(e, _panel_context.HTTPException):
            return e
        if isinstance(e, _panel_context.OperationalError) and __import__('reseller_portal.database', fromlist=['writer_busy']).writer_busy(e):
            _panel_context.db.session.rollback()
            _panel_context.app.logger.warning('Database busy at %s',_panel_context.request.endpoint)
            return _panel_context.jsonify(error='Database temporarily unavailable. Your changes were not confirmed.'),503,{'Retry-After':'5'}
        _panel_context.app.logger.exception("Unhandled exception")
        return "Internal Server Error", 500

    return {
        '_unhandled': _unhandled,
    }


def bind_csrf_protect_ui(_panel_context):
    @_panel_context.app.before_request
    def _csrf_protect_ui():
        req = _panel_context.request
        if req.is_json:
            req.max_content_length = 4 * 1024 * 1024
        elif req.mimetype == 'application/x-www-form-urlencoded':
            req.max_content_length = 2 * 1024 * 1024
        if req.max_content_length is not None and req.content_length is not None and req.content_length > req.max_content_length:
            return _panel_context.jsonify(error='Request body too large'), 413
        from panel_core.web_security import explicit_api_credential, same_origin_header
        if req.routing_exception is not None:
            return
        if _panel_context.csrf_required(req.method, req.path,
                _panel_context.session.get('_user_id') or _panel_context.session.get('rp_id'),
                req.blueprint, explicit_api_credential(req.headers)):
            if not same_origin_header(req.headers.get('Origin'), req.host_url):
                return _panel_context.jsonify(error='Cross-origin request refused'), 403
            if not getattr(_panel_context.g, 'csrf_valid', False):
                _panel_context.csrf.protect()

    return {
        '_csrf_protect_ui': _csrf_protect_ui,
    }


def bind_inject_nav_flags(_panel_context):
    @_panel_context.app.context_processor
    def inject_nav_flags():
        v = set(_panel_context.current_app.view_functions.keys())
        from panel_core.security_foundation import https_mode
        transport_notice = ('HTTP connection: credentials may be exposed.' if not _panel_context.request.is_secure else
                            'HTTPS is active, but HTTP compatibility is permitted.' if https_mode('WG_REQUIRE_HTTPS') != 'strict' or https_mode('WG_REQUIRE_NODE_HTTPS') != 'strict' else '')
        return {'HAS_NODES': 'nodes' in v, 'HAS_SETTINGS': 'settings_page' in v, 'HAS_AMNEZIAWG': 'amneziawg_page' in v,
                'PANEL_TRANSPORT_NOTICE': transport_notice if 'operations.page' in v else '',
                'PANEL_SECURITY_TRANSPORT': https_mode('WG_REQUIRE_HTTPS'),
                'PANEL_SECURITY_NODE_TRANSPORT': https_mode('WG_REQUIRE_NODE_HTTPS')}


    @_panel_context.app.context_processor
    def inject_panel_timezone():
        try:
            timezone_name = (
                _panel_context._panel_timezone_name()
                or 'UTC'
            )
        except Exception:
            timezone_name = 'UTC'

        return {
            'PANEL_TIMEZONE': timezone_name,
            'PANEL_VERSION': _panel_context.PANEL_VERSION
        }

    return {
        'inject_nav_flags': inject_nav_flags,
        'inject_panel_timezone': inject_panel_timezone,
    }


def bind_request_cookie_secure(_panel_context):
    def _request_cookie_secure(current_app):
        return bool(_panel_context.Config.SECURE_COOKIES or _panel_context._original_cookie_secure(current_app) or _panel_context.request.is_secure)

    return {
        '_request_cookie_secure': _request_cookie_secure,
    }


def bind_log_request(_panel_context):
    @_panel_context.app.after_request
    def _log_request(resp):
        try:
            path = _panel_context.request.path


            quiet = (_panel_context.request.method in ('GET', 'HEAD') and resp.status_code < 400
                     and (path.startswith(('/static/', '/reseller-assets/'))
                          or path in ('/api/healthz', '/api/app_logs', '/api/timezone')))
            if not quiet:
                rule = _panel_context.request.url_rule.rule if _panel_context.request.url_rule else path
                _panel_context.app.logger.info('HTTP %s %s %s', _panel_context.request.method, _panel_context.safe_path(rule), resp.status_code)
        except Exception:
            pass
        return resp


    @_panel_context.app.after_request
    def cache_headers(resp):
        if (_panel_context.request.endpoint in ('static','reseller.static')
                and _panel_context.request.path.startswith(('/static/','/reseller-assets/'))
                and _panel_context.request.path.endswith(('.css','.js','.svg','.png','.woff2'))):
            resp.headers['Cache-Control'] = 'public, max-age=300'
        return resp


    @_panel_context.app.after_request
    def inject_sec_headers(resp):
        secure_now = _panel_context._is_https()

        try:
            secure_flag = bool(secure_now or _panel_context.Config.SECURE_COOKIES)

            req = _panel_context.request
            from panel_core.web_security import explicit_api_credential
            public_read = req.path.startswith(('/u/', '/s/', '/api/u/')) and req.method in ('GET','HEAD')
            machine = req.path.startswith('/api/') and explicit_api_credential(req.headers) and not (
                _panel_context.session.get('_user_id') or _panel_context.session.get('rp_id'))
            if req.endpoint not in ('static','reseller.static') and not public_read and not machine:
                resp.set_cookie(
                    "csrf_token",
                    _panel_context.generate_csrf(),
                    samesite="Lax",
                    secure=secure_flag,
                    httponly=False,
                )
        except Exception as e:
            _panel_context.app.logger.debug("inject_sec_headers: failed to set csrf_token cookie: %s", e)

        resp.headers.setdefault('X-Frame-Options', 'DENY')

        try:
            s = _panel_context._load_panel_settings()
            if s.get('hsts') and secure_now:
                resp.headers.setdefault(
                    'Strict-Transport-Security',
                    'max-age=31536000; includeSubDomains; preload'
                )
        except Exception:
            pass
        try:
            if _panel_context._is_https():
                ct = (resp.headers.get("Content-Type") or "").lower()
                if "text/html" in ct:
                    add = "upgrade-insecure-requests; block-all-mixed-content"
                    cur = (resp.headers.get("Content-Security-Policy") or "").strip()
                    if cur:
                        if "upgrade-insecure-requests" not in cur:
                            resp.headers["Content-Security-Policy"] = cur.rstrip("; ") + "; " + add
                    else:
                        resp.headers["Content-Security-Policy"] = add
        except Exception:
            pass


        return resp


    @_panel_context.app.before_request
    def _https_redirect():
        try:
            if _panel_context.request.routing_exception is not None:
                return
            s = _panel_context._load_panel_settings() or {}
            from panel_core.security_foundation import https_required
            strict_transport = https_required('WG_REQUIRE_HTTPS')
            tls_redirect = bool(s.get('force_https_redirect') and getattr(_panel_context.app, '_tls_enabled_effective', False))
            if not (strict_transport or tls_redirect):
                return

            if _panel_context.request.is_secure:
                return

            req = _panel_context.request
            if (req.path or '').startswith('/api/'):
                from panel_core.security_foundation import local_api_transport
                provenance = req.environ.get('werkzeug.proxy_fix.orig') or {}
                original = provenance.get('REMOTE_ADDR', req.remote_addr)
                from urllib.parse import urlsplit
                host = urlsplit(req.host_url).hostname
                if not provenance.get('forwarded') and local_api_transport(req.remote_addr, original, host,
                        req.headers.get('Authorization') or req.headers.get('X-API-KEY'),
                        _panel_context.session.get('_user_id') or req.headers.get('Cookie')):
                    return  
                return _panel_context.jsonify(error='HTTPS required'), 403
            if req.method not in ('GET','HEAD') or (strict_transport and not tls_redirect):
                return 'HTTPS required', 403

            from panel_core.web_security import https_location
            full = req.full_path.rstrip('?')
            try:
                target = https_location((s.get('domain') or '').strip(), req.host, s.get('https_port'), full, _panel_context.app.config.get('TRUSTED_HOSTS') or ())
            except (ValueError, TypeError):
                return 'HTTPS required; configure the canonical panel domain.', 403
            return _panel_context.redirect(target, code=302)

        except Exception as e:
            _panel_context.current_app.logger.warning("HTTPS policy check failed")
            return "Transport policy unavailable", 503


    
    hooks = _panel_context.app.before_request_funcs[None]
    hooks.remove(_https_redirect)
    hooks.insert(0, _https_redirect)

    @_panel_context.app.after_request
    def _maybe_hsts(resp):
        try:
            s = _panel_context._load_panel_settings()
            if s.get('hsts') and _panel_context.request.is_secure:
                resp.headers.setdefault('Strict-Transport-Security',
                                        'max-age=31536000; includeSubDomains; preload')
        except Exception:
            pass
        return resp


    @_panel_context.app.after_request
    def security_headers(resp):
        p = (_panel_context.request.path or '').lower()

        from panel_core.web_security import apply_headers, csp_nonce, NONCE_ENDPOINTS
        endpoint = _panel_context.request.endpoint
        nonce = csp_nonce() if resp.mimetype == 'text/html' and endpoint in NONCE_ENDPOINTS else None
        apply_headers(resp, _panel_context.request.path,
                      endpoint=_panel_context.request.endpoint,
                      secure=_panel_context.request.is_secure,
                      csp_mode=os.getenv('WG_WEB_CSP_MODE','compatible'), nonce=nonce)

        if endpoint in ('static','reseller.static') and p.startswith('/static/') and p.endswith(('.woff2','.woff','.ttf','.otf')):
            resp.headers.setdefault('Access-Control-Allow-Origin', '*')
            if p.endswith('.woff2'): resp.headers.setdefault('Content-Type','font/woff2')
            elif p.endswith('.woff'): resp.headers.setdefault('Content-Type','font/woff')
            elif p.endswith('.ttf'):  resp.headers.setdefault('Content-Type','font/ttf')
            elif p.endswith('.otf'):  resp.headers.setdefault('Content-Type','font/otf')

        return resp

    return {
        '_log_request': _log_request,
        'cache_headers': cache_headers,
        'inject_sec_headers': inject_sec_headers,
        '_https_redirect': _https_redirect,
        '_maybe_hsts': _maybe_hsts,
        'security_headers': security_headers,
    }
