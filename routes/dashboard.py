def build_routes(*,
    InterfaceConfig,
    _wg_runtime_snapshot,
    Peer,
    current_app,
    db,
    jsonify,
    login_required,
    now_ts,
    psutil,
    re,
    render_template,
    require_api_key,
    require_api_key_or_login,
    subprocess,
    text,
    time,
):

    @require_api_key_or_login
    def healthz():
        try:
            db.session.execute(text('SELECT 1'))
            db.session.rollback()
        except Exception:
            db.session.rollback()
            return jsonify(ok=False, error='database_unavailable'), 503
        return jsonify(ok=True, ts=now_ts()), 200

    @login_required
    def api_docs_page():
        import json
        from pathlib import Path
        root = Path(current_app.static_folder) / 'openapi'
        groups = []
        try:
            inventory = json.loads((root / 'route-inventory.json').read_text(encoding='utf-8'))
            for key, label in (('native_and_workspace', 'Panel / workspace'), ('node', 'Node agent')):
                for row in inventory[key]:
                    groups.append(dict(row, section=label, access=', '.join(row['guards']) or 'See handler / route reference'))
            application = json.loads((root / 'bot-apps.json').read_text(encoding='utf-8'))
            for path, methods in application['paths'].items():
                for method, operation in methods.items():
                    groups.append(dict(path=path, method=method, handler=operation['operationId'], section='Application API', access='Application key / route scopes'))
        except (OSError, ValueError, KeyError, TypeError):
            current_app.logger.warning('Packaged API index unavailable')
            groups = []
        return render_template('api_docs.html', api_inventory=groups)

    @login_required
    def index():
        return render_template('index.html')

    @require_api_key
    def stats_mini():
        try:
            cpu = round(
                psutil.cpu_percent(
                    interval=0.2,
                )
                or 0.0,
                1,
            )

            mem = round(
                psutil.virtual_memory().percent
                or 0.0,
                1,
            )

            disk = round(
                psutil.disk_usage('/').percent
                or 0.0,
                1,
            )

            uptime_secs = max(
                0,
                int(
                    time.time()
                    - psutil.boot_time()
                ),
            )

            if uptime_secs >= 48 * 3600:
                days = (
                    uptime_secs
                    // 86400
                )

                hours = (
                    uptime_secs
                    % 86400
                ) // 3600

                uptime_value = int(days)
                uptime_unit = 'd'

                uptime_str = (
                    f'{days}d'
                    + (
                        f' {hours}h'
                        if hours
                        else ''
                    )
                )

            else:
                hours = (
                    uptime_secs
                    // 3600
                )

                uptime_value = int(hours)
                uptime_unit = 'h'
                uptime_str = f'{hours}h'

            from panel_core.runtime_counters import handshake_window
            active_within_seconds = handshake_window()
            now_epoch = int(
                time.time()
            )

            local_names = [row.name for row in InterfaceConfig.query.all()
                           if not row.node_id and ':' not in row.name]
            _, handshake_map = _wg_runtime_snapshot(local_names)

            activity = {
                'active': 0,
                'idle': 0,
                'blocked': 0,
                'total': 0,
            }

            rows = (
                db.session.query(
                    Peer.status,
                    Peer.public_key,
                    InterfaceConfig.name,
                )
                .join(
                    InterfaceConfig,
                    Peer.iface_id
                    == InterfaceConfig.id,
                )
                .all()
            )

            for (
                stored_status,
                public_key,
                iface_name,
            ) in rows:

                activity['total'] += 1

                stored_status = str(
                    stored_status
                    or ''
                ).lower()

                iface_name = str(
                    iface_name
                    or ''
                )

                if stored_status == 'blocked':
                    activity['blocked'] += 1
                    continue

                is_node = bool(
                    re.match(
                        r'^n\d+:',
                        iface_name,
                    )
                )

                if is_node:
                    if stored_status == 'online':
                        activity['active'] += 1

                    else:
                        activity['idle'] += 1

                    continue

                device_name = (
                    iface_name
                    .split(':')[-1]
                )

                handshake = int(
                    handshake_map.get(
                        (
                            device_name,
                            public_key,
                        )
                    )
                    or handshake_map.get(
                        (
                            iface_name,
                            public_key,
                        )
                    )
                    or 0
                )

                if (
                    handshake
                    and now_epoch - handshake
                    <= active_within_seconds
                ):
                    activity['active'] += 1

                else:
                    activity['idle'] += 1

            counts = {
                'active': activity['active'],
                'idle': activity['idle'],
                'blocked': activity['blocked'],
                'total': activity['total'],
                'activity_window_seconds': (
                    active_within_seconds
                ),

                'online': activity['active'],
                'offline': activity['idle'],
            }

            return jsonify({
                'cpu': cpu,
                'mem': mem,
                'disk': disk,
                'uptime_value': uptime_value,
                'uptime_unit': uptime_unit,
                'uptime_str': uptime_str,
                'counts': counts,
            }), 200

        except Exception:
            current_app.logger.exception(
                'Mini stats failed'
            )

            return jsonify(
                error='stats_unavailable',
            ), 503

    return {
        'healthz': healthz,
        'api_docs_page': api_docs_page,
        'index': index,
        'stats_mini': stats_mini,
    }
