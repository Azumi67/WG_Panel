from auth import recent_admin_required
from panel_core.backup_inventory import credential_inventory

def build_routes(*,
    BACKUP_AUTO_DIR,
    BASE_DIR,
    BytesIO,
    InterfaceConfig,
    Node,
    PANEL_VERSION,
    Path,
    Peer,
    ShortLink,
    Subscription,
    SubscriptionPeer,
    ValidationError,
    _admin_security_budget,
    _backup_prefs_load,
    _backup_prefs_save,
    _backup_restore_impl,
    _bundle_node_wg_backups,
    _db_path,
    _env_bundle,
    _jsonl_bundle,
    _load_backup_last,
    _load_backup_schedule,
    _next_run,
    _norm_adminlog,
    _panel_filename_stamp,
    _read_api_key,
    _record_backup,
    _save_autobackup,
    _save_backup_schedule,
    _send_zip_telegram,
    admin_required,
    app,
    current_app,
    current_user,
    datetime,
    db,
    json,
    jsonify,
    login_required,
    os,
    re,
    render_template,
    request,
    require_api_key,
    require_api_key_or_login,
    send_file,
    socket,
    validate_csrf,
    zipfile,
):

    @login_required
    @admin_required
    def backup_page():
        from panel_core.backup_encryption import configured_password, BackupEncryptionError
        try:
            encryption = 'enabled' if configured_password() is not None else 'disabled'
        except BackupEncryptionError:
            encryption = 'error'
        return render_template('backup.html', database_backend=db.engine.dialect.name, backup_encryption=encryption)

    @login_required
    @admin_required
    @recent_admin_required
    def backup_encryption_setup():
        from panel_core.backup_encryption import initialize_password, BackupEncryptionError
        from models import AdminAccount
        headers = {'Cache-Control': 'no-store'}
        if not request.is_secure:
            return jsonify(ok=False, message='Open the panel over trusted HTTPS to configure backup encryption.'), 403, headers
        try:
            validate_csrf(request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token'))
        except ValidationError:
            return jsonify(ok=False, message='Refresh the page and try again.'), 400, headers
        if not _admin_security_budget():
            return jsonify(ok=False, message='Too many security requests. Try again later.'), 429, headers
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(ok=False, message='Invalid request.'), 400, headers
        password, confirmation, current = (data.get(key) for key in ('password', 'confirmation', 'current'))
        if not all(isinstance(value, str) and len(value) <= 1024 for value in (password, confirmation, current)) or password != confirmation:
            return jsonify(ok=False, message='Enter matching backup passwords and your administrator password.'), 400, headers
        account = AdminAccount.query.first()
        if not account or not account.verify_pw(current):
            return jsonify(ok=False, message='Administrator password is incorrect.'), 403, headers
        try:
            initialize_password(password.encode('utf-8'))
        except (BackupEncryptionError, UnicodeError) as exc:
            message = str(exc) if isinstance(exc, BackupEncryptionError) else 'Invalid password encoding.'
            return jsonify(ok=False, message=message), 409, headers
        current_app.logger.info('Backup encryption initialized by administrator.')
        return jsonify(ok=True, encryption='enabled'), 200, headers

    @login_required
    @admin_required
    @recent_admin_required
    def backup_restore():
        return _backup_restore_impl()

    @recent_admin_required
    def backup_restore_api():
        return _backup_restore_impl()

    @login_required
    @admin_required
    def backup_telegram_archive():
        from panel_core.telegram_restore import consume
        if not getattr(current_user, 'is_admin', False):
            return jsonify(ok=False, error='admin_session_required'), 403
        try:
            validate_csrf(request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token'))
        except ValidationError:
            return jsonify(ok=False, message='Refresh the page and try again.'), 400
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(ok=False, message='Invalid restore reference.'), 400
        try:
            data = consume(app.instance_path, payload.get('reference'))
        except FileNotFoundError:
            return jsonify(ok=False, message='Upload expired or already opened. Send the ZIP again in Telegram.'), 404
        except (OSError, RuntimeError):
            return jsonify(ok=False, message='Temporary archive is unavailable.'), 503
        response = send_file(BytesIO(data), mimetype='application/zip', as_attachment=True, download_name='telegram-backup.zip')
        response.headers['Cache-Control'] = 'no-store'
        return response

    @login_required
    @admin_required
    def backup_inspect():
        import tempfile
        import zipfile
        from pathlib import Path

        f = request.files.get('file')

        if not f or not (f.filename or '').lower().endswith('.zip'):
            return jsonify(
                ok=False,
                error='no_file',
                message='Please upload a .zip backup file.'
            ), 400

        tmp = tempfile.NamedTemporaryFile(delete=False)

        try:
            from panel_core.backup_integrity import MAX_TOTAL, CHUNK
            total=0
            while True:
                chunk=f.stream.read(CHUNK)
                if not chunk:break
                total+=len(chunk)
                if total>MAX_TOTAL:
                    tmp.close()
                    return jsonify(ok=False,error='backup_too_large',message='Backup exceeds the 2 GiB upload limit.'),413
                tmp.write(chunk)
            tmp.flush()
            tmp.close()

            from panel_core.backup_encryption import unwrap_upload, BackupEncryptionError
            try:
                encrypted = unwrap_upload(tmp.name)
            except BackupEncryptionError as exc:
                return jsonify(ok=False, error='backup_encryption', message=str(exc)), 400
            except zipfile.BadZipFile:
                return jsonify(ok=False, error='invalid_zip', message='File is not a valid ZIP backup.'), 400

            try:
                z = zipfile.ZipFile(tmp.name, 'r')
            except Exception:
                return jsonify(
                    ok=False,
                    error='invalid_zip',
                    message='File is not a valid ZIP backup.'
                ), 400

            try:
                from panel_core.backup_integrity import verify_archive, validate_restore_files, destination, atomic_write
                try:
                    integrity = verify_archive(z)
                    from panel_core.awg_backup import inspect as inspect_awg
                    awg_rows = inspect_awg(z)
                    from panel_core.node_awg_backup import inspect_panel
                    node_awg_rows = inspect_panel(z)
                except (ValueError, RuntimeError, TypeError, UnicodeError) as exc:
                    return jsonify(ok=False, error='invalid_backup', message=str(exc)), 400

                names = z.namelist()

                has_db = any(
                    n.startswith('db/') and not n.endswith('/')
                    for n in names
                )

                has_inst = any(
                    n.startswith('instance/') and not n.endswith('/')
                    for n in names
                )

                has_wg = any(
                    n.startswith('wg/') and n.endswith('.conf')
                    for n in names
                )

                has_node_wg = any(
                    n.startswith('nodes/') and '/wg/' in n and n.endswith('.conf')
                    for n in names
                )

                has_env = any(
                    n == 'env/.env'
                    for n in names
                )

                has_node_env = any(
                    n.startswith('nodes/') and n.endswith('/env/.env')
                    for n in names
                )

                local_wg_files = sorted([
                    os.path.basename(n)
                    for n in names
                    if n.startswith('wg/') and n.endswith('.conf')
                ])

                node_wg_files = []
                node_wg_nodes = {}
                node_env_files = []
                node_env_nodes = {}

                for n in names:
                    m = re.match(r'^nodes/(\d+)/wg/([^/]+\.conf)$', n)
                    if m:
                        node_id = int(m.group(1))
                        filename = os.path.basename(m.group(2))

                        node_wg_files.append({
                            'node_id': node_id,
                            'file': filename,
                            'path': n,
                        })

                        node_wg_nodes.setdefault(str(node_id), 0)
                        node_wg_nodes[str(node_id)] += 1
                        continue

                    m_env = re.match(r'^nodes/(\d+)/env/\.env$', n)
                    if m_env:
                        node_id = int(m_env.group(1))

                        node_env_files.append({
                            'node_id': node_id,
                            'file': '.env',
                            'path': n,
                        })

                        node_env_nodes.setdefault(str(node_id), 0)
                        node_env_nodes[str(node_id)] += 1
                        continue

                def _read_text(member):
                    try:
                        with z.open(member) as fh:
                            return fh.read().decode('utf-8', 'replace').strip()
                    except Exception:
                        return None

                def _read_json(member):
                    txt = _read_text(member)
                    if not txt:
                        return None
                    try:
                        return json.loads(txt)
                    except Exception:
                        return None

                created = _read_text('meta/created.txt')
                host = _read_text('meta/host.txt')
                manifest = _read_json('meta/manifest.json')
                node_wg_backup = _read_json('meta/node_wg_backup.json')

                runtime_settings = _read_json('instance/runtime.json') or {}
                panel_settings = _read_json('instance/panel_settings.json') or {}
                app_meta = _read_json('meta/app.json') or {}

                kind = 'unknown'

                if has_db and has_inst:
                    kind = 'full'
                elif has_db:
                    kind = 'db'
                elif has_inst:
                    kind = 'settings'

                contains = {
                    'database': bool(has_db),
                    'settings': bool(has_inst),
                    'local_wireguard_conf': bool(has_wg),
                    'local_awg_conf': bool(awg_rows),
                    'remote_node_wireguard_conf': bool(has_node_wg),
                    'env_file': bool(has_env),
                    'remote_node_env': bool(has_node_env),
                    **credential_inventory(names, manifest),
                    'manifest': bool(manifest),
                }

                counts = {
                    'local_wg_files': len(local_wg_files),
                    'local_awg_interfaces': len(awg_rows),
                    'node_wg_files': len(node_wg_files),
                    'node_wg_nodes': len(node_wg_nodes),
                    'node_env_files': len(node_env_files),
                    'node_env_nodes': len(node_env_nodes),
                    'instance_files': len([
                        n for n in names
                        if n.startswith('instance/') and not n.endswith('/')
                    ]),
                    'db_files': len([
                        n for n in names
                        if n.startswith('db/') and not n.endswith('/')
                    ]),
                }

                return jsonify(
                    ok=True,
                    integrity=integrity,
                    backup_encryption="aes-256-gcm" if encrypted else "none",
                    kind=kind,

                    has_db=has_db,
                    has_settings=has_inst,
                    has_wg=has_wg,
                    has_node_wg=has_node_wg,
                    has_env=has_env,
                    has_node_env=has_node_env,

                    contains=contains,
                    counts=counts,
                    has_awg=bool(awg_rows),
                    awg_interfaces=awg_rows,
                    node_awg_interfaces=node_awg_rows,
                    has_node_awg=any(r['managed'] or r['test'] for r in node_awg_rows),

                    local_wg_files=local_wg_files,
                    node_wg_files=node_wg_files,
                    node_wg_nodes=node_wg_nodes,
                    node_env_files=node_env_files,
                    node_env_nodes=node_env_nodes,

                    created=created,
                    host=host,

                    manifest=manifest,
                    node_wg_backup=node_wg_backup,

                    runtime=runtime_settings,
                    panel_settings=panel_settings,
                    app_meta=app_meta,
                )

            finally:
                try:
                    z.close()
                except Exception:
                    pass

        finally:
            try:
                Path(tmp.name).unlink(missing_ok=True)
            except Exception:
                pass

    @login_required
    @admin_required
    def backup_node_agent_install_command():
        node_id = request.args.get('node_id', type=int)
        node = db.session.get(Node, node_id) if node_id else None

        api_key = ''
        base_url = ''

        if node:
            try:
                api_key = _read_api_key(node)
            except Exception:
                api_key = ''
            base_url = getattr(node, 'base_url', '') or ''

        command = "sudo bash ./agent/node.sh --archive ./wgpanel-release.zip"

        return jsonify(
            ok=True,
            node_id=node_id,
            node_name=getattr(node, 'name', None) if node else None,
            base_url=base_url,
            has_api_key=bool(api_key),
            command=command,
            next_command="sudo wgnode",
            notes=[
                "Transfer the independently verified bootstrap, signed archive and sidecars to the node. Install the trusted release public key first.",
                "After installation, reopen the setup menu using sudo wgnode.",
                "Use the same API key and port as the node record in this panel.",
                "Return to the panel, test the node, then restore node WireGuard configs."
            ],
        )

    @login_required
    @admin_required
    def backups_autolist():
        root = Path(BACKUP_AUTO_DIR)
        from panel_core.backup_storage import directory, open_file
        try:
            with directory(root, create=True):
                pass
        except (OSError, ValueError):
            return jsonify(ok=False,error='unsafe_backup_storage'),409

        files = []
        for p in root.glob('*.zip'):
            if p.is_symlink() or not p.is_file():continue
            try:
                with open_file(p, private=True) as stream:
                    st = os.fstat(stream.fileno())
            except (OSError, ValueError):
                continue
            files.append({
                "name": p.name,
                "size": st.st_size,
                "ts": int(st.st_mtime),
            })

        files.sort(key=lambda x: x["ts"], reverse=True)
        return jsonify(files=files)

    @recent_admin_required
    def backups_auto(fname):
        safe_name = os.path.basename(
            str(fname or '')
        )

        if (
            not safe_name or safe_name != fname or '\\' in safe_name
            or any(ord(char) < 32 or ord(char) == 127 for char in safe_name)
            or not safe_name.lower().endswith('.zip')
        ):
            return jsonify(
                ok=False,
                error='invalid_filename',
                message='Invalid backup filename.',
            ), 400

        backup_root = Path(BACKUP_AUTO_DIR)

        backup_path = backup_root / safe_name
        if backup_path.is_symlink():
            return jsonify(ok=False, error='invalid_path', message='Symbolic links are not valid backup files.'), 400

        try:
            backup_path.relative_to(
                backup_root
            )
        except ValueError:
            return jsonify(
                ok=False,
                error='invalid_path',
                message='Invalid backup path.',
            ), 400

        if not backup_path.is_file():
            return jsonify(
                ok=False,
                error='not_found',
                message='The saved backup was not found.',
            ), 404

        from panel_core.backup_storage import open_file, directory
        try:
            with open_file(backup_path, private=True) as stream:
                info = os.fstat(stream.fileno())
        except (OSError, ValueError):
            return jsonify(ok=False,error='unsafe_backup_file',message='Review saved backup file permissions.'),409

        if request.method == 'DELETE':
            try:
                file_size = info.st_size
                with directory(backup_root) as fd:
                    current = os.stat(safe_name, dir_fd=fd, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                        raise ValueError('Backup file changed during deletion.')
                    os.unlink(safe_name, dir_fd=fd)
                    os.fsync(fd)

                current_app.logger.info(
                    'Automatic backup deleted: '
                    'file=%s size=%s',
                    safe_name,
                    file_size,
                )

                try:
                    _norm_adminlog({
                        'action': 'auto_backup_delete',
                        'details': (
                            f'file={safe_name}; '
                            f'size={file_size}'
                        ),
                        'channel': (
                            'api'
                            if (
                                request.headers.get(
                                    'Authorization'
                                )
                                or request.headers.get(
                                    'X-API-KEY'
                                )
                            )
                            else 'web'
                        ),
                    })
                except Exception:
                    pass

                return jsonify(
                    ok=True,
                    deleted=safe_name,
                    size=file_size,
                    message='Automatic backup deleted.',
                )

            except PermissionError:
                return jsonify(
                    ok=False,
                    error='permission_denied',
                    message=(
                        'The panel does not have permission '
                        'to delete this backup.'
                    ),
                ), 403

            except Exception as exc:
                current_app.logger.exception(
                    'Could not delete automatic backup '
                    '%s: %s',
                    safe_name,
                    exc,
                )

                return jsonify(
                    ok=False,
                    error='delete_failed',
                    message='Backup deletion failed; review server logs.',
                ), 500

        download = (
            request.args.get('download')
            == '1'
        )

        
        from panel_core.backup_storage import directory, checked
        try:
            with directory(backup_root) as fd:
                handle = os.open(safe_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            stream = os.fdopen(handle, 'rb')
            try:
                checked(stream.fileno(), private=True)
                response=send_file(stream,mimetype='application/zip',as_attachment=True,download_name=safe_name,conditional=False)
            except BaseException:
                stream.close()
                raise
            response.call_on_close(stream.close)
        except (OSError, ValueError):
            return jsonify(ok=False,error='unsafe_backup_file',message='Review saved backup file permissions.'),409
        response.headers['Cache-Control']='private, no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        return response

    @login_required
    @admin_required
    def inspect_saved_auto_backup(fname):
        safe_name = os.path.basename(
            str(fname or '')
        )

        if (
            not safe_name or safe_name != fname or '\\' in safe_name
            or any(ord(char) < 32 or ord(char) == 127 for char in safe_name)
            or not safe_name.lower().endswith('.zip')
        ):
            return jsonify(
                ok=False,
                error='invalid_filename',
                message='Invalid backup filename.',
            ), 400

        backup_root = Path(BACKUP_AUTO_DIR)
        backup_path = backup_root / safe_name
        if backup_path.is_symlink():
            return jsonify(ok=False, error='invalid_path', message='Symbolic links are not valid backup files.'), 400

        try:
            backup_path.relative_to(backup_root)
        except ValueError:
            return jsonify(
                ok=False,
                error='invalid_path',
                message='Invalid backup path.',
            ), 400

        if not backup_path.is_file():
            return jsonify(
                ok=False,
                error='not_found',
                message=(
                    'The saved backup file was not found.'
                ),
            ), 404

        try:
            from panel_core.backup_encryption import opened_backup, BackupEncryptionError
            from panel_core.backup_storage import open_file
            with open_file(backup_path, private=True):
                pass
            with opened_backup(backup_path) as plain, zipfile.ZipFile(plain, 'r') as archive:
                from panel_core.backup_integrity import verify_archive
                try:
                    integrity=verify_archive(archive)
                    from panel_core.awg_backup import inspect as inspect_awg
                    awg_rows=inspect_awg(archive)
                    from panel_core.node_awg_backup import inspect_panel
                    node_awg_rows=inspect_panel(archive)
                except (ValueError, RuntimeError, TypeError, UnicodeError) as exc:return jsonify(ok=False,error='invalid_backup',message=str(exc)),400
                names = archive.namelist()

                def existing_files(prefix):
                    return [
                        name
                        for name in names
                        if (
                            name.startswith(prefix)
                            and not name.endswith('/')
                        )
                    ]

                def read_text(member):
                    if member not in names:
                        return None

                    try:
                        return (
                            archive.read(member)
                            .decode(
                                'utf-8',
                                'replace',
                            )
                            .strip()
                        )
                    except Exception:
                        return None

                def read_json(member):
                    text = read_text(member)

                    if not text:
                        return None

                    try:
                        return json.loads(text)
                    except Exception:
                        return None

                db_files = existing_files('db/')
                instance_files = existing_files(
                    'instance/'
                )

                local_wg_files = sorted([
                    os.path.basename(name)
                    for name in names
                    if (
                        name.startswith('wg/')
                        and name.endswith('.conf')
                    )
                ])

                node_wg_files = []
                node_wg_nodes = {}

                node_env_files = []
                node_env_nodes = {}

                for member in names:
                    match = re.match(
                        r'^nodes/(\d+)/wg/'
                        r'([^/]+\.conf)$',
                        member,
                    )

                    if match:
                        node_id = int(
                            match.group(1)
                        )

                        filename = os.path.basename(
                            match.group(2)
                        )

                        node_wg_files.append({
                            'node_id': node_id,
                            'file': filename,
                            'path': member,
                        })

                        node_key = str(node_id)

                        node_wg_nodes[node_key] = (
                            node_wg_nodes.get(
                                node_key,
                                0,
                            )
                            + 1
                        )

                        continue

                    match = re.match(
                        r'^nodes/(\d+)/env/\.env$',
                        member,
                    )

                    if match:
                        node_id = int(
                            match.group(1)
                        )

                        node_env_files.append({
                            'node_id': node_id,
                            'file': '.env',
                            'path': member,
                        })

                        node_key = str(node_id)

                        node_env_nodes[node_key] = (
                            node_env_nodes.get(
                                node_key,
                                0,
                            )
                            + 1
                        )

                has_db = bool(db_files)
                has_settings = bool(
                    instance_files
                )
                has_wg = bool(
                    local_wg_files
                )
                has_node_wg = bool(
                    node_wg_files
                )
                has_env = (
                    'env/.env'
                    in names
                )
                has_node_env = bool(
                    node_env_files
                )

                if has_db and has_settings:
                    kind = 'full'
                elif has_db:
                    kind = 'db'
                elif has_settings:
                    kind = 'settings'
                else:
                    kind = 'unknown'

                manifest = (
                    read_json(
                        'meta/manifest.json'
                    )
                    or {}
                )

                node_backup_results = (
                    read_json(
                        'meta/node_wg_backup.json'
                    )
                    or []
                )

                runtime_settings = (
                    read_json(
                        'instance/runtime.json'
                    )
                    or {}
                )

                panel_settings = (
                    read_json(
                        'instance/panel_settings.json'
                    )
                    or {}
                )

                app_meta = (
                    read_json(
                        'meta/app.json'
                    )
                    or {}
                )

                contains = {
                    'database': has_db,
                    'settings': has_settings,
                    'env_file': has_env,
                    'local_wireguard_conf': (
                        has_wg
                    ),
                    'local_awg_conf': bool(awg_rows),
                    'remote_node_wireguard_conf': (
                        has_node_wg
                    ),
                    'remote_node_env': (
                        has_node_env
                    ),
                    **credential_inventory(names, manifest),
                    'manifest': bool(manifest),
                }

                counts = {
                    'db_files': len(
                        db_files
                    ),
                    'instance_files': len(
                        instance_files
                    ),
                    'local_wg_files': len(
                        local_wg_files
                    ),
                    'local_awg_interfaces': len(awg_rows),
                    'node_wg_files': len(
                        node_wg_files
                    ),
                    'node_wg_nodes': len(
                        node_wg_nodes
                    ),
                    'node_env_files': len(
                        node_env_files
                    ),
                    'node_env_nodes': len(
                        node_env_nodes
                    ),
                }

                stat = backup_path.stat()

                return jsonify(
                    ok=True,
                    integrity=integrity,
                    backup_encryption="aes-256-gcm" if plain != backup_path else "none",
                    filename=backup_path.name,
                    size=stat.st_size,
                    modified=int(
                        stat.st_mtime
                    ),
                    kind=kind,
                    created=read_text(
                        'meta/created.txt'
                    ),
                    host=read_text(
                        'meta/host.txt'
                    ),

                    has_db=has_db,
                    has_settings=has_settings,
                    has_wg=has_wg,
                    has_node_wg=has_node_wg,
                    has_env=has_env,
                    has_node_env=has_node_env,

                    contains=contains,
                    counts=counts,
                    has_awg=bool(awg_rows),
                    awg_interfaces=awg_rows,
                    node_awg_interfaces=node_awg_rows,
                    has_node_awg=any(r['managed'] or r['test'] for r in node_awg_rows),

                    local_wg_files=(
                        local_wg_files
                    ),
                    node_wg_files=(
                        node_wg_files
                    ),
                    node_wg_nodes=(
                        node_wg_nodes
                    ),
                    node_env_files=(
                        node_env_files
                    ),
                    node_env_nodes=(
                        node_env_nodes
                    ),

                    manifest=manifest,
                    node_wg_backup=(
                        node_backup_results
                    ),
                    runtime=runtime_settings,
                    panel_settings=(
                        panel_settings
                    ),
                    app_meta=app_meta,
                )

        except BackupEncryptionError as exc:
            return jsonify(ok=False, error="backup_encryption", message=str(exc)), 400
        except zipfile.BadZipFile:
            return jsonify(
                ok=False,
                error='invalid_zip',
                message=(
                    'The saved file is not a valid '
                    'ZIP backup.'
                ),
            ), 400

        except Exception as exc:
            app.logger.exception(
                'Saved auto-backup inspection '
                'failed for %s: %s',
                safe_name,
                exc,
            )

            return jsonify(
                ok=False,
                error='inspection_failed',
                message=str(exc),
            ), 500

    @require_api_key_or_login
    def backup_get():
        return jsonify(_backup_prefs_load())

    @require_api_key_or_login
    def backup_post():
        data = request.get_json(silent=True) or {}
        saved = _backup_prefs_save(data)
        return jsonify(ok=True, prefs=saved)

    @require_api_key_or_login
    def backup_db():
        from panel_core.backup_encryption import configured_password, protect_bytes, BackupEncryptionError
        try:
            password = configured_password()
        except BackupEncryptionError as exc:
            return jsonify(error='backup_encryption', message=str(exc)), 503
        if password is None:
            return jsonify(error='backup_encryption_required', message='Configure a backup password before creating a new backup. Existing legacy backups can still be restored.'), 409
        if db.engine.dialect.name != 'postgresql':
            return jsonify(error='postgresql_required'), 409

        mem = BytesIO()
        with zipfile.ZipFile(mem, 'w', zipfile.ZIP_DEFLATED) as z:
            from panel_core.postgres_backup import postgres_dump
            from panel_core.backup_snapshot import collect_counts, add_inventory
            from sqlalchemy import text
            with db.engine.connect().execution_options(isolation_level='REPEATABLE READ') as conn:
                with conn.begin():
                    conn.execute(text('SET TRANSACTION READ ONLY'))
                    conn.execute(text("SET LOCAL idle_in_transaction_session_timeout = '240s'"))
                    conn.execute(text("SET LOCAL statement_timeout = '30s'"))
                    snapshot_id = conn.execute(text('SELECT pg_export_snapshot()')).scalar_one()
                    counts = collect_counts(conn)
                    with postgres_dump(db.engine.url, snapshot=snapshot_id) as dump_path:
                        z.write(dump_path, arcname='db/wgpanel-postgresql.dump')
            add_inventory(z, counts)
            z.writestr('meta/database-engine.txt', 'postgresql (pg_dump custom format)\n')
            z.writestr('meta/created.txt', datetime.utcnow().isoformat(timespec='seconds') + 'Z')
            from panel_core.backup_integrity import add_integrity
            add_integrity(z)

        mem.seek(0)

        ts = _panel_filename_stamp()
        fname = f'wgpanel_db_{ts}.zip'
        try:
            if password is not None:
                mem = BytesIO(protect_bytes(mem.getvalue(), password))
        except BackupEncryptionError as exc:
            return jsonify(error='backup_encryption', message=str(exc)), 400


        try:
            _norm_adminlog({
                "action": "backup_db",
                "details": f"file={fname} size={mem.getbuffer().nbytes}B",
                "channel": "api" if request.headers.get('Authorization') or request.headers.get('X-API-KEY') else "web"
            })
        except Exception:
            pass

        try: _record_backup('db')
        except Exception as e: current_app.logger.debug("record_backup(db) failed: %s", e)

        resp = send_file(mem, mimetype='application/zip', as_attachment=True, download_name=fname)
        resp.headers['Cache-Control'] = 'private, no-store'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Backup-Integrity'] = 'sha256'
        resp.headers['X-Backup-Encryption'] = 'aes-256-gcm' if password is not None else 'none'
        resp.headers['X-Backup-Kind'] = 'db'
        resp.headers['X-Backup-Timestamp'] = ts
        return resp

    @require_api_key_or_login
    def backup_last_get():

        last = _load_backup_last() or {}
        def to_epoch(iso):
            try:
                from datetime import datetime, timezone
                return int(datetime.fromisoformat(iso.replace('Z','+00:00')).timestamp())
            except Exception:
                return 0

        candidates = [to_epoch(last.get(k,'')) for k in ('db_last','settings_last','full_last')]
        best = max(candidates) if any(candidates) else 0
        return jsonify(last_backup_ts = (best if best > 0 else None))

    @require_api_key_or_login
    def backup_last_post():
        data = request.get_json(silent=True) or {}
        kind = (data.get('kind') or 'full').lower()
        try:
            ts = int(data.get('last_backup_ts')) if data.get('last_backup_ts') is not None else None
        except Exception:
            ts = None
        try:
            _record_backup(kind, ts)
        except Exception as e:
            current_app.logger.debug("record_backup(%s) failed: %s", kind, e)
        return jsonify(ok=True)

    @require_api_key_or_login
    def backup_settings():
        from panel_core.backup_encryption import configured_password, protect_bytes, BackupEncryptionError
        try:
            password = configured_password()
        except BackupEncryptionError as exc:
            return jsonify(error='backup_encryption', message=str(exc)), 503
        if password is None:
            return jsonify(error='backup_encryption_required', message='Configure a backup password before creating a new backup. Existing legacy backups can still be restored.'), 409
        mem = BytesIO()
        with zipfile.ZipFile(mem, 'w', zipfile.ZIP_DEFLATED) as z:
            try:
                _jsonl_bundle(z)
            except (OSError, ValueError):
                return jsonify(error='backup_storage_unsafe',message='A settings backup source is unsafe or unavailable.'),409
            z.writestr('meta/created.txt', datetime.utcnow().isoformat(timespec='seconds') + 'Z')
            from panel_core.backup_integrity import add_integrity
            add_integrity(z)

        mem.seek(0)

        ts = _panel_filename_stamp()
        fname = f'wgpanel_settings_{ts}.zip'
        try:
            if password is not None:
                mem = BytesIO(protect_bytes(mem.getvalue(), password))
        except BackupEncryptionError as exc:
            return jsonify(error='backup_encryption', message=str(exc)), 400


        try:
            _norm_adminlog({
                "action": "backup_settings",
                "details": f"file={fname} size={mem.getbuffer().nbytes}B",
                "channel": "api" if request.headers.get('Authorization') or request.headers.get('X-API-KEY') else "web"
            })
        except Exception:
            pass

        try: _record_backup('settings')
        except Exception as e: current_app.logger.debug("record_backup(settings) failed: %s", e)

        resp = send_file(mem, mimetype='application/zip', as_attachment=True, download_name=fname)
        resp.headers['Cache-Control'] = 'private, no-store'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Backup-Integrity'] = 'sha256'
        resp.headers['X-Backup-Encryption'] = 'aes-256-gcm' if password is not None else 'none'
        resp.headers['X-Backup-Kind'] = 'settings'
        resp.headers['X-Backup-Timestamp'] = ts
        return resp

    @require_api_key_or_login
    def backup_full():
        from panel_core.backup_encryption import configured_password, protect_bytes, BackupEncryptionError
        try:
            password = configured_password()
        except BackupEncryptionError as exc:
            return jsonify(error='backup_encryption', message=str(exc)), 503
        if password is None:
            return jsonify(error='backup_encryption_required', message='Configure a backup password before creating a new backup. Existing legacy backups can still be restored.'), 409
        prefs = _backup_prefs_load()
        database_backend = db.engine.dialect.name
        if database_backend != 'postgresql':
            return jsonify(error='postgresql_required'), 409
        database_included = False

        include_wg = (
            request.args.get('wg') or
            ('1' if prefs.get('include_wg') else '0')
        ) == '1'

        send_tg = (
            request.args.get('tg') or
            ('1' if prefs.get('send_to_telegram') else '0')
        ) == '1'

        auto_flag = (request.args.get('auto') or '0') == '1'
        selected_chat_id = (request.args.get("chat_id")or "").strip()
        if send_tg and password is None:
            return jsonify(error='backup_encryption_required', message='Configure a backup password before sending backups to Telegram.'), 409
        
        if current_user.is_authenticated and (send_tg or auto_flag):
            try:validate_csrf(request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token'))
            except ValidationError:return jsonify(error='A valid CSRF token is required for backup delivery or storage.'),400

        node_wg_results = []
        awg_count = 0
        saved_auto_backup = None

        mem = BytesIO()

        with zipfile.ZipFile(mem, 'w', zipfile.ZIP_DEFLATED) as z:


            from panel_core.awg_backup import collect as collect_awg, validate_database_snapshot
            from sqlalchemy import text
            def include_awg(execute):
                if not include_wg:
                    return 0
                count=collect_awg(z,Path(app.instance_path)/'locks')
                validate_database_snapshot(z,execute)
                return count

            if database_backend == 'postgresql':
                from panel_core.postgres_backup import postgres_dump
                from panel_core.backup_snapshot import collect_counts, add_inventory
                with db.engine.connect().execution_options(isolation_level='REPEATABLE READ') as conn:
                    with conn.begin():
                        conn.execute(text('SET TRANSACTION READ ONLY'))
                        conn.execute(text("SET LOCAL idle_in_transaction_session_timeout = '240s'"))
                        conn.execute(text("SET LOCAL statement_timeout = '30s'"))
                        snapshot_id = conn.execute(text('SELECT pg_export_snapshot()')).scalar_one()
                        manifest_counts = collect_counts(conn)
                        if include_wg:
                            try:
                                awg_count = include_awg(lambda sql: conn.execute(text(sql)))
                            except (ValueError, RuntimeError, OSError, TimeoutError, TypeError):
                                current_app.logger.warning('AWG backup could not obtain a valid database/file snapshot.')
                                return jsonify(error='AWG backup files differ from the database snapshot or are busy. Retry after peer operations finish.'),409
                        with postgres_dump(db.engine.url, snapshot=snapshot_id) as dump_path:
                            z.write(dump_path, arcname='db/wgpanel-postgresql.dump')
                add_inventory(z, manifest_counts)
                database_included = True
                z.writestr('meta/database-engine.txt', 'postgresql (pg_dump custom format)\n')
            try:
                _jsonl_bundle(z)
                _env_bundle(z)
            except (OSError, ValueError):
                return jsonify(error='backup_storage_unsafe',message='A local backup source is unsafe or unavailable. Review file permissions.'),409

            if include_wg:
                wgdir = app.config.get('WG_CONF_PATH') or '/etc/wireguard/'

                from panel_core.backup_storage import add_file, directory
                from agent.network_security import interface_name
                try:
                    with directory(Path(wgdir)) as fd:
                        local_files = sorted(name for name in os.listdir(fd) if name.endswith('.conf'))
                    for name in local_files:
                        interface_name(name[:-5])
                        add_file(z, Path(wgdir) / name, f'wg/{name}')
                except (OSError, ValueError):
                    return jsonify(error='network_backup_unavailable', message='Local network configuration is unsafe or unavailable. No backup was saved.'),409

                try:
                    node_wg_results = _bundle_node_wg_backups(z)
                except Exception as e:
                    current_app.logger.warning("Node backup bundle skipped: %s", e)
                    node_wg_results = [{
                        'ok': False,
                        'files': [],
                        'env_file': False,
                        'error': str(e),
                    }]

            created_at = datetime.utcnow().isoformat(timespec='seconds') + 'Z'

            z.writestr('meta/created.txt', created_at)
            z.writestr('meta/host.txt', socket.gethostname())

            z.writestr(
                'meta/app.json',
                json.dumps({
                    'database_backend': database_backend,
                    'db_uri': db.engine.url.render_as_string(hide_password=True),
                    'wg_conf_path': app.config.get('WG_CONF_PATH') or '/etc/wireguard/',
                }, indent=2)
            )

            z.writestr(
                'meta/node_wg_backup.json',
                json.dumps(node_wg_results, indent=2)
            )


            # Count the files actually collected, not a later directory listing.
            local_wg_count = sum(name.startswith('wg/') and name.endswith('.conf') for name in z.namelist())

            node_wg_count = 0
            node_env_count = 0

            try:
                for rec in node_wg_results or []:
                    node_wg_count += len(rec.get('files') or [])
                    if rec.get('env_file'):
                        node_env_count += 1
            except Exception:
                node_wg_count = 0
                node_env_count = 0

            panel_env_exists = 'env/.env' in z.namelist()

            z.writestr(
                'meta/manifest.json',
                json.dumps({
                    'created_at': created_at,
                    'kind': 'full',
                    'panel_version': PANEL_VERSION,
                    'contains': {
                        'database': database_included,
                        'instance_json': any(n.startswith('instance/') and not n.endswith('/') for n in z.namelist()),
                        'env_file': bool(panel_env_exists),
                        'remote_node_env': bool(node_env_count > 0),
                        'short_links': database_included,
                        'short_links_storage': 'database' if database_included else 'not_detected',
                        'password_hashes_expected': database_included,
                        'backup_password_included': False,
                        'subscriptions': database_included,
                        'nodes_metadata': database_included,
                        'reseller_tables_in_db_snapshot': database_included,
                        'reseller_2fa_and_payment_records': database_included,
                        'local_wireguard_conf': bool(include_wg and local_wg_count > 0),
                        'local_awg_conf': bool(awg_count),
                        'remote_node_wireguard_conf': bool(include_wg and node_wg_count > 0),
                    },
                    'counts': {
                        **manifest_counts,
                        'local_wg_files': int(local_wg_count or 0),
                        'local_awg_interfaces': awg_count,
                        'node_wg_files': int(node_wg_count or 0),
                        'node_env_files': int(node_env_count or 0),
                    },
                    'node_wg_backup': node_wg_results,
                }, indent=2)
            )
            from panel_core.backup_integrity import add_integrity
            add_integrity(z)

        mem.seek(0)

        ts = _panel_filename_stamp()
        fname = f'wgpanel_full_backup_{ts}.zip'
        try:
            data = protect_bytes(mem.getvalue(), password)
        except BackupEncryptionError as exc:
            return jsonify(error='backup_encryption', message=str(exc)), 400


        if auto_flag:
            try:
                schedule = (_load_backup_schedule())
                keep = int(schedule.get("keep",7,))
            except Exception:
                keep = 7

            try:
                saved_auto_backup = _save_autobackup(data, keep=keep, prune=not any(not r.get('ok') and r.get('error') != 'node_disabled' for r in node_wg_results))
            except Exception as e:
                saved_auto_backup = None
                current_app.logger.error("Automatic backup storage failed: %s", type(e).__name__)
                return jsonify(error="backup_storage_failed", message="Automatic backup could not be stored."), 503


        telegram_ok = None
        telegram_message = ""

        if send_tg:
            telegram_ok, telegram_message = (
                _send_zip_telegram(data,fname,chat_id=selected_chat_id or None,))

        if send_tg and telegram_ok is False:
            current_app.logger.warning("Backup Telegram send failed: %s",telegram_message,)


        try:
            node_wg_count = 0
            node_env_count = 0

            for rec in node_wg_results or []:
                node_wg_count += len(rec.get('files') or [])
                if rec.get('env_file'):
                    node_env_count += 1

            _norm_adminlog({
                "action": "backup_full",
                "details": (
                    f"file={fname} size={len(data)}B "
                    f"wg={int(include_wg)} tg={int(send_tg)} auto={int(auto_flag)} "
                    f"node_wg_nodes={len(node_wg_results or [])} "
                    f"node_wg_files={node_wg_count} "
                    f"node_env_files={node_env_count}"
                ),
                "channel": (
                    "api"
                    if request.headers.get('Authorization') or request.headers.get('X-API-KEY')
                    else "web"
                ),
            })
        except Exception:
            pass

        try:
            _record_backup('full')
        except Exception as e:
            current_app.logger.debug("record_backup(full) failed: %s", e)

        out = BytesIO(data)
        out.seek(0)

        resp = send_file(
            out,
            mimetype='application/zip',
            as_attachment=True,
            download_name=fname,
        )

        try:
            node_env_count = sum(
                1 for rec in (node_wg_results or [])
                if rec.get('env_file')
            )
        except Exception:
            node_env_count = 0

        resp.headers['Cache-Control'] = 'private, no-store'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Backup-Integrity'] = 'sha256'
        resp.headers['X-Backup-Encryption'] = 'aes-256-gcm' if password is not None else 'none'
        resp.headers['X-Backup-AWG'] = str(awg_count)
        resp.headers['X-Backup-Partial'] = '1' if any(not r.get('ok') and r.get('error') != 'node_disabled' for r in node_wg_results) else '0'
        if send_tg:
            resp.headers['X-Backup-Telegram-Sent'] = '1' if telegram_ok is True else '0'
            if telegram_ok is not True:
                resp.headers['X-Backup-Telegram-Message'] = 'Delivery was not confirmed. Review Activity logs.'
        resp.headers['X-Backup-Kind'] = 'full'
        resp.headers['X-Backup-Timestamp'] = ts
        resp.headers['X-Backup-WG'] = (
            '1'
            if include_wg
            else '0'
        )
        resp.headers['X-Backup-TG'] = (
           '1'
           if send_tg
           else '0'
        )
        resp.headers['X-Backup-AUTO'] = (
            '1'
            if auto_flag
            else '0'
        )
        resp.headers['X-Backup-Node-WG'] = str(
            len(
                node_wg_results
                or []
            )
        )
        resp.headers['X-Backup-Node-ENV'] = str(
            node_env_count
        )

        if isinstance(
            saved_auto_backup,
            dict,
        ):
            saved_name = str(
                saved_auto_backup.get(
                    'name'
                )
                or ''
            ).strip()

            try:
                saved_size = int(
                    saved_auto_backup.get(
                        'size'
                    )
                    or 0
                )
            except Exception:
                saved_size = 0

            try:
                saved_timestamp = int(saved_auto_backup.get('ts')or 0)
            except Exception:
                saved_timestamp = 0

            if saved_name:
                resp.headers[
                    'X-Backup-Saved-Name'
                ] = saved_name

            resp.headers[
                'X-Backup-Saved-Size'
            ] = str(
                saved_size
            )

            resp.headers[
                'X-Backup-Saved-Timestamp'
            ] = str(
                saved_timestamp
            )

        return resp

    @require_api_key_or_login
    def backup_status():
        reference = request.args.get('restore')
        if reference is not None:
            if not current_user.is_authenticated or not getattr(current_user, 'is_admin', False):
                return jsonify(ok=False, error='admin_session_required'), 403
            from scripts.postgres_restore import read_status, list_status
            try:
                if reference == 'history':
                    return jsonify(ok=True,history=list_status()),200,{'Cache-Control':'no-store'}
                result = read_status(reference)
            except ValueError:
                return jsonify(ok=False, error='restore_not_found'), 404
            except FileNotFoundError:
                if reference == 'latest':
                    return jsonify(ok=False, error='restore_not_found'), 200, {'Cache-Control': 'no-store'}
                return jsonify(ok=False, error='restore_not_found'), 404
            except (OSError, RuntimeError):
                return jsonify(ok=False, error='restore_status_unavailable'), 503
            return jsonify(ok=True, **result), 200, {'Cache-Control': 'no-store'}
        return jsonify(_load_backup_last())

    @require_api_key_or_login
    def backup_schedule_get():
        s = _load_backup_schedule()
        s["next_run"] = _next_run(s)
        return jsonify(s)

    @require_api_key_or_login
    def backup_schedule_post():
        data = request.get_json(silent=True) or {}
        s = _save_backup_schedule(data)
        s["next_run"] = _next_run(s)
        return jsonify(ok=True, **s)

    return {
        'backup_page': backup_page,
        'backup_encryption_setup': backup_encryption_setup,
        'backup_restore': backup_restore,
        'backup_restore_api': backup_restore_api,
        'backup_inspect': backup_inspect,
        'backup_telegram_archive': backup_telegram_archive,
        'backup_node_agent_install_command': backup_node_agent_install_command,
        'backups_autolist': backups_autolist,
        'backups_auto': backups_auto,
        'inspect_saved_auto_backup': inspect_saved_auto_backup,
        'backup_get': backup_get,
        'backup_post': backup_post,
        'backup_db': backup_db,
        'backup_last_get': backup_last_get,
        'backup_last_post': backup_last_post,
        'backup_settings': backup_settings,
        'backup_full': backup_full,
        'backup_status': backup_status,
        'backup_schedule_get': backup_schedule_get,
        'backup_schedule_post': backup_schedule_post,
    }
