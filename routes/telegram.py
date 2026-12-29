def build_routes(*,
    TELEGRAM_ADMIN_LOG_FILE,
    TELEGRAM_HB_FILE,
    TELEGRAM_LOG_FILE,
    TELEGRAM_SETTINGS_FILE,
    _app_log_line,
    _extend_file,
    _in_range,
    _json_load,
    _json_save,
    _last_cleared,
    _load_tg_admins,
    _load_tg_settings,
    _now_iso,
    _panel_display_datetime,
    _panel_timezone_name,
    _parse_tg,
    _read_tail,
    _save_tg_admins,
    _save_tg_settings,
    _utc_timestamp_iso,
    abort,
    admin_required,
    app,
    csrf,
    current_app,
    from_ts,
    isoz,
    json,
    jsonify,
    login_required,
    now_ts,
    os,
    request,
    requests,
    require_api_key,
    require_api_key_or_login,
):

    @login_required
    def tg_test():
        try:
            s = _load_tg_settings()
            if not s.get('enabled') or not s.get('bot_running', True):
                return jsonify(error="Telegram is disabled."), 400

            token = (s.get('bot_token') or '').strip()
            if not token:
                return jsonify(error="Bot token is not set."), 400

            admins = _load_tg_admins() or []
            recips = []
            for a in admins:
                chat_id = a.get('id') or a.get('tg_id') or a.get('chat_id')
                if chat_id and not a.get('muted'):
                    recips.append(chat_id)

            if not recips:
                return jsonify(error="No active (unmuted) admins with valid IDs."), 400

            from panel_core.telegram_notices import card
            message = (card('آزمایش ارسال', [('کانال','ربات مدیریت پنل')], 'ارسال اعلان به این گفتگو فعال است.') if s.get('language')=='fa' else card('Test delivery', [('Channel','Panel admin bot')], 'Your panel notifications can reach this chat.'))['text']
            failures = []
            for chat_id in recips:
                try:
                    from panel_core.telegram_security import telegram_session, telegram_url
                    with telegram_session() as client:
                        r = client.post(
                        telegram_url(token, "sendMessage"),
                        json={"chat_id": chat_id,
                              "text": message,
                              "parse_mode": "HTML"},
                        timeout=(6, 15)
                    )
                    if r.status_code != 200:
                        failures.append({"chat_id": chat_id, "status": r.status_code, "error": "Telegram rejected delivery."})
                except requests.exceptions.ConnectTimeout:
                    failures.append({"chat_id": chat_id, "error": "Connection to Telegram timed out. Check outbound HTTPS, DNS and proxy settings."})
                except requests.exceptions.ReadTimeout:
                    failures.append({"chat_id": chat_id, "error": "Telegram response timed out. Delivery is uncertain; the message was not automatically resent."})
                except requests.exceptions.SSLError:
                    failures.append({"chat_id": chat_id, "error": "TLS verification failed while connecting to Telegram."})
                except requests.exceptions.ConnectionError:
                    failures.append({"chat_id": chat_id, "error": "Could not connect to Telegram. Check outbound network access and DNS."})
                except Exception as e:
                    failures.append({"chat_id": chat_id, "error": type(e).__name__})

            if failures and len(failures) == len(recips):
                current_app.logger.warning("Telegram test failed: %s", failures)
                return jsonify(error="Telegram delivery failed. Check the connection and recipient details below.",
                               detail=failures[:3]), 502

            if failures:
                current_app.logger.warning("Telegram test partial failure: %s", failures)
                return jsonify(ok=False, sent=len(recips)-len(failures), failures=len(failures)), 207

            return jsonify(ok=True, sent=len(recips))
        except Exception:
            current_app.logger.exception("Telegram test error")
            return jsonify(error="Server error while sending test"), 500

    @require_api_key_or_login
    def tg_settings_get():
        from flask import g
        from panel_core.telegram_token_storage import runtime_config
        if getattr(g,'controller_api_principal',None) and not getattr(g,'telegram_actor_id',None):abort(403)
        s = _load_tg_settings()
        return jsonify(
            enabled=s['enabled'],
            language=s['language'],
            has_token=bool(runtime_config(TELEGRAM_SETTINGS_FILE)[2]),
            bot_running=s.get('bot_running',True),
            notify=s['notify']
        )

    @require_api_key_or_login
    def tg_settings_post():
        from flask import g
        if getattr(g,'controller_api_principal',None) and not getattr(g,'telegram_actor_id',None):abort(403)
        data = request.get_json(silent=True)
        if not isinstance(data,dict) or set(data)-{'enabled','notify','language'}:
            return jsonify(error='Invalid notification settings'),400
        if 'enabled' in data and type(data['enabled']) is not bool:
            return jsonify(error='Invalid enabled value'),400
        enabled = data.get('enabled',False)
        notify = data.get('notify',{})
        allowed_rules=_load_tg_settings()['notify']
        if not isinstance(notify,dict) or any(k not in allowed_rules or type(v) is not bool for k,v in notify.items()):
            return jsonify(error='Invalid notification rule'),400
        changes={'notify':notify}
        if 'enabled' in data:changes['enabled']=enabled
        if 'language' in data:
            if data['language'] not in ('en','fa'):return jsonify(error='Choose English or Persian.'),400
            changes['language']=data['language']
        _save_tg_settings(changes)
        return jsonify(ok=True)

    def ensure_admin_bot_service():
        """Queue start of only the installed admin bot. Never restart the panel."""
        if current_app.testing:return True
        import subprocess
        try:
            result=subprocess.run(['/usr/bin/systemctl','--no-block','start','wg-panel-bot.service'],
                                  stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=4)
            return result.returncode==0
        except (OSError,subprocess.TimeoutExpired):
            return False

    @login_required
    @admin_required
    def tg_token_set():
        data = request.get_json(silent=True)
        tok = data.get('bot_token','').strip() if isinstance(data,dict) and isinstance(data.get('bot_token'),str) else ''
        from panel_core.telegram_security import TOKEN
        if not TOKEN.fullmatch(tok):
            return jsonify(error='Valid Telegram bot token required'), 400
        
        
        from reseller_portal import service as reseller_service
        from reseller_portal.models import ManagementBot
        bot_id=tok.split(':',1)[0]
        try:
            shop=reseller_service.fresh_setting('bot_token')
            if (shop and reseller_service.decrypt(shop).split(':',1)[0]==bot_id) or ManagementBot.query.filter_by(bot_id=bot_id).first():
                return jsonify(error='Use a separate administrator bot token.'),409
        except Exception:
            return jsonify(error='Could not verify independent bot identities.'),503
        import secrets
        _save_tg_settings({'bot_token': tok, 'token_override': True, 'bot_revision': secrets.token_hex(16)})
        ready=not _load_tg_settings().get('bot_running',True) or ensure_admin_bot_service()
        return jsonify(ok=True, message='Token saved. Polling reloads automatically if the bot is enabled.',
                       warning=None if ready else 'Token saved, but the admin bot service could not be started. Check Panel Center.')

    @login_required
    @admin_required
    def tg_token_clear():
        import secrets
        _save_tg_settings({'bot_token':'', 'token_override':True, 'bot_revision':secrets.token_hex(16)})
        return jsonify(ok=True, message='Bot disconnected. The worker will stop polling; the saved token was removed.')

    @login_required
    @admin_required
    def tg_runtime():
        from panel_core.telegram_token_storage import runtime_config
        import secrets
        data=request.get_json(silent=True)
        action=data.get('action') if isinstance(data,dict) else None
        if action not in ('restart','stop','resume'):
            return jsonify(error='Invalid bot action'),400
        running, revision, token=runtime_config(TELEGRAM_SETTINGS_FILE)
        if action in ('resume','restart') and not token:
            return jsonify(error='Save a bot token first.'),409
        if action=='restart' and not running:
            return jsonify(error='Resume the bot before restarting.'),409
        _save_tg_settings({'bot_running':action!='stop','bot_revision':secrets.token_hex(16)})
        current_app.logger.info('Admin Telegram runtime action: %s',action)
        ready=action=='stop' or ensure_admin_bot_service()
        return jsonify(ok=True,bot_running=action!='stop',message='Runtime change saved. Waiting for the bot worker to confirm.',
                       warning=None if ready else 'State saved, but the admin bot service could not be started. Check Panel Center.')

    @require_api_key_or_login
    def tg_team_access():
        from flask import g
        if not getattr(g,'telegram_team_actor',False):abort(403)
        if not _load_tg_settings().get('bot_running',True):abort(403)
        return jsonify(username=g.team_account.username,grants=g.team_grants)

    @require_api_key_or_login
    def tg_admins_get():
        from flask import g
        rows=_load_tg_admins()
        if getattr(g,'controller_api_principal',None):
            from reseller_portal.team_access import TeamTelegramIdentity
            assigned={r.telegram_id for r in TeamTelegramIdentity.query.all()}
            rows=[r for r in rows if str(r['id']) not in assigned]
        return jsonify(
            admins=rows,
            display_timezone=_panel_timezone_name(),
            server_epoch=now_ts(),
        )

    @login_required
    def tg_admins_post():
        data = request.get_json() or {}
        tg_id = str(data.get('tg_id') or data.get('id') or '').strip()
        from panel_core.telegram_security import valid_id
        if not valid_id(tg_id):
            return jsonify(error='tg_id numeric'), 400
        from reseller_portal.team_access import telegram_identity
        if telegram_identity(tg_id):
            return jsonify(error='This ID is already assigned to a team account.'),409
        username = (data.get('username') or '').lstrip('@').strip()
        note = (data.get('note') or '').strip()
        muted = bool(data.get('muted', False))

        admins = _load_tg_admins()
        found = next((a for a in admins if a['id'] == tg_id), None)
        if found:
            found.update({
                'username': username,
                'note': note,
                'muted': muted,
            })
        else:
            admins.append({
                'id': tg_id,
                'username': username,
                'note': note,
                'muted': muted,
                'created_at': _now_iso(),
            })
        _save_tg_admins(admins)
        return jsonify(ok=True, admins=admins)

    @login_required
    def tg_admins_del(tg_id):
        admins = [a for a in _load_tg_admins() if a['id'] != str(tg_id)]
        _save_tg_admins(admins)
        return jsonify(ok=True, admins=admins)

    @login_required
    def tg_logs_get():

        fmt   = (request.args.get('format') or 'json').lower().strip()
        level = (request.args.get('level') or '').lower().strip()
        q     = (request.args.get('q') or '').lower().strip()
        from_s = request.args.get('from') or ''
        to_s   = request.args.get('to') or ''
        limit  = int(request.args.get('limit') or 500)

        tail = _read_tail(TELEGRAM_LOG_FILE, 20000) or ""
        lines = tail.splitlines()

        if fmt == 'txt':
            return jsonify(logs=tail if tail else '(no logs yet)')

        out = []
        for s in lines:
            rec = _parse_tg(s)
            if level and rec.get('kind') != level:
                continue
            if q and q not in rec.get('raw','').lower():
                continue
            if not _in_range(rec.get('ts_dt'), from_s, to_s):
                continue
            out.append({
                "ts":   rec.get("ts_iso"),
                "kind": rec.get("kind"),
                "text": rec.get("text"),
            })

        out = out[-max(50, min(limit, 2000)):]

        for row in out:
            if row.get('ts'):
                row['time_display'] = _panel_display_datetime(
                    row['ts'],
                    seconds=True,
                )

        return jsonify(
            logs=out,
            display_timezone=_panel_timezone_name(),
            server_epoch=now_ts(),
        )

    @login_required
    def tg_logs_del():
        try:
            open(TELEGRAM_LOG_FILE, 'w').close()
            _last_cleared("tg_app")
        except Exception as exc:
            app.logger.warning('Telegram log clear failed (%s)', type(exc).__name__)
            return jsonify(ok=False, error='log_clear_failed'), 500
        return jsonify(ok=True)

    @login_required
    @admin_required
    def telegram_worker_logs(stream):

        from reseller_portal.bot_runtime_log import log_path, NAMES
        if stream not in NAMES:
            abort(404)
        try:
            limit = max(10, min(int(request.args.get('limit') or 500), 2000))
        except (ValueError, TypeError):
            return jsonify(error='Invalid limit'), 400
        level = (request.args.get('level') or '').lower().strip()
        q = (request.args.get('q') or '').lower().strip()[:128]
        if level and level not in ('info','warning','error'):
            return jsonify(logs=[], display_timezone=_panel_timezone_name())
        tail = _read_tail(str(log_path(app.instance_path, stream)), 500_000) or ''
        output = []
        for line in tail.splitlines():
            rec = _app_log_line(line)
            if not rec.get('ts') or (level and rec['level'] != level) or (q and q not in rec['msg'].lower()):
                continue
            rec['time_display'] = _panel_display_datetime(rec['ts'], seconds=True)
            output.append(rec)
        return jsonify(logs=output[-limit:], display_timezone=_panel_timezone_name(), server_epoch=now_ts())

    @login_required
    def tg_status():
        hb = _json_load(
            TELEGRAM_HB_FILE,
            {},
        )

        last = int(
            hb.get('ts')
            or 0
        )

        sec = max(
            15,
            int(
                current_app.config.get(
                    'TG_HEARTBEAT_SEC',
                    60,
                )
                or 60
            ),
        )

        heartbeat_age = (
            max(
                0,
                now_ts() - last,
            )
            if last
            else None
        )

        heartbeat_fresh = bool(
            last
            and heartbeat_age
            <= max(
                180,
                sec * 4,
            )
        )
        process_alive = False

        try:
            pid = int(
                hb.get('pid')
                or 0
            )

            if pid > 1:
                os.kill(
                    pid,
                    0,
                )
                process_alive = True

        except ProcessLookupError:
            process_alive = False

        except PermissionError:
            process_alive = True

        except Exception:
            process_alive = False

        from panel_core.telegram_token_storage import runtime_config
        running, revision, token = runtime_config(TELEGRAM_SETTINGS_FILE)
        generation_matches = hb.get('revision','') == revision
        online = bool(running and token and generation_matches and heartbeat_fresh and process_alive)

        if not token:
            state = 'disconnected'
        elif not running:
            state = 'stopping' if heartbeat_fresh and process_alive else 'stopped'
        elif online:
            state = 'online'
        elif not generation_matches:
            state = 'waiting_for_worker'

        elif process_alive:
            state = 'running_heartbeat_stale'

        else:
            state = 'offline'

        return jsonify(
            bot_online=online,
            bot_running=running,
            has_token=bool(token),
            state=state,
            heartbeat_fresh=heartbeat_fresh,
            process_alive=process_alive,
            heartbeat_age_seconds=heartbeat_age,
            heartbeat_interval_seconds=sec,
            last_seen=(
                isoz(
                    from_ts(last)
                )
                if last
                else None
            ),
            pid=hb.get('pid'),
            version=hb.get('version'),
        )

    @csrf.exempt
    @require_api_key
    def tg_heartbeat():
        data = (
            request.get_json(
                silent=True,
            )
            or {}
        )

        rec = {
            'ts': now_ts(),
            'revision': str(data.get('revision') or '')[:64],
            'pid': data.get('pid'),
            'version': (
                data.get('version')
                or 'unknown'
            ),
            'panel': (
                data.get('panel')
                or ''
            ),
            'service': (
                data.get('service')
                or 'telegram-bot'
            ),
        }

        _json_save(
            TELEGRAM_HB_FILE,
            rec,
        )

        _extend_file(
            TELEGRAM_LOG_FILE,
            (
                f"[{isoz(from_ts(rec['ts']))}] "
                f"heartbeat "
                f"pid={rec['pid']} "
                f"v={rec['version']} "
                f"service={rec['service']}"
            ),
            source='telegram',
        )

        return jsonify(
            ok=True,
            server_ts=rec['ts'],
        )

    @login_required
    def tg_admin_logs():
        tail = _read_tail(
            TELEGRAM_ADMIN_LOG_FILE,
            20000,
        )

        rows = []

        for line in tail.splitlines():
            try:
                row = json.loads(line)

                normalized = _utc_timestamp_iso(
                    row.get('ts')
                )

                if normalized:
                    row['ts'] = normalized
                    row['time_display'] = _panel_display_datetime(
                        normalized,
                        seconds=True,
                    )

                rows.append(row)

            except Exception:
                continue

        return jsonify({
            'logs': rows,
            'display_timezone': _panel_timezone_name(),
            'server_epoch': now_ts(),
        })

    @login_required
    def tg_adminlogs_clear():
        with open(TELEGRAM_ADMIN_LOG_FILE, 'w', encoding='utf-8') as f:
            pass
        return jsonify(ok=True)

    @csrf.exempt
    @require_api_key
    def tg_adminlog():

        data = request.get_json(silent=True) or {}
        from flask import g
        from panel_core.log_redaction import redact
        if not isinstance(data,dict):return jsonify(error="Invalid log event"),400
        rec = {
            "ts": _now_iso(),
            "admin_id": getattr(g,"telegram_actor_id",None) or str(data.get("admin_id") or "")[:64],
            "admin_username": redact(data.get("admin_username") or "")[:128],
            "action": redact(data.get("action") or "")[:128],
            "details": redact(data.get("details") or "")[:4000]
        }
        _extend_file(TELEGRAM_ADMIN_LOG_FILE, json.dumps(rec, ensure_ascii=False))
        _extend_file(TELEGRAM_LOG_FILE, f"[{rec['ts']}] admin {rec['admin_id']} {rec['action']} {rec['details']}")
        return jsonify(ok=True, recorded=True)

    return {
        'tg_test': tg_test,
        'tg_settings_get': tg_settings_get,
        'tg_settings_post': tg_settings_post,
        'tg_token_set': tg_token_set,
        'tg_token_clear': tg_token_clear,
        'tg_admins_get': tg_admins_get,
        'tg_admins_post': tg_admins_post,
        'tg_admins_del': tg_admins_del,
        'tg_logs_get': tg_logs_get,
        'tg_logs_del': tg_logs_del,
        'telegram_worker_logs': telegram_worker_logs,
        'tg_status': tg_status,
        'tg_runtime': tg_runtime,
        'tg_team_access': tg_team_access,
        'tg_heartbeat': tg_heartbeat,
        'tg_admin_logs': tg_admin_logs,
        'tg_adminlogs_clear': tg_adminlogs_clear,
        'tg_adminlog': tg_adminlog,
    }
