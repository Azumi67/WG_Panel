def bind_services(*,
    BACKUP_AUTO_DIR,
    BACKUP_LAST_FILE,
    BACKUP_PREFS_FILE,
    BACKUP_SCHEDULE_FILE,
    BASE_DIR,
    BytesIO,
    DB_PATH,
    Node,
    Path,
    _json_load,
    _json_save,
    _norm_adminlog,
    _panel_filename_stamp,
    _panel_timezone,
    _panel_timezone_name,
    _read_api_key,
    app,
    current_app,
    datetime,
    db,
    json,
    jsonify,
    os,
    re,
    request,
    requests,
    secrets,
    tempfile,
    zipfile,
):

    def _save_autobackup(data_bytes: bytes, keep: int | None = None, prune: bool = True) -> dict:

        from panel_core.backup_storage import directory, atomic_write, open_file
        from panel_core.backup_encryption import authenticate_bytes, configured_password
        
        authenticate_bytes(data_bytes, configured_password())
        root = Path(BACKUP_AUTO_DIR)
        with directory(root, create=True) as fd:
            os.fchmod(fd, 0o700)
        import fcntl
        from panel_core.backup_storage import checked
        with directory(root, private=True) as fd:
            lock = os.open('.retention.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            checked(lock, private=True)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ts = _panel_filename_stamp()
            name = f"auto_full_{ts}_{secrets.token_hex(4)}.zip"
            path = root / name
            atomic_write(path, BytesIO(data_bytes), exclusive=True)
            with open_file(path, private=True) as stream:
                st = os.fstat(stream.fileno())

            if keep is None:
                try:
                    sched = _load_backup_schedule()
                    keep = int(sched.get("keep", 7))
                except Exception:
                    keep = 7

            keep = max(1, int(keep or 1))

            if not prune:
                return {"name": name, "size": st.st_size, "ts": int(st.st_mtime)}
            
            
            from panel_core.backup_storage import checked
            with directory(root, private=True) as fd:
                candidates = []
                for item in os.listdir(fd):
                    if item == name or not re.fullmatch(r'auto_full_[A-Za-z0-9_-]+\.zip', item):
                        continue
                    try:
                        handle = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                        try:
                            info = checked(handle, private=True)
                            candidates.append((info.st_mtime, item, info.st_ino, info.st_dev))
                        finally:
                            os.close(handle)
                    except (OSError, ValueError):
                        continue
                for _, item, ino, dev in sorted(candidates, reverse=True)[max(0, keep-1):]:
                    try:
                        info = os.stat(item, dir_fd=fd, follow_symlinks=False)
                        if (info.st_ino, info.st_dev) == (ino, dev):
                            os.unlink(item, dir_fd=fd)
                    except OSError:
                        pass
                os.fsync(fd)

            return {"name": name, "size": st.st_size, "ts": int(st.st_mtime)}
        finally:
            os.close(lock)

    def _db_path():
        return DB_PATH if os.path.isfile(DB_PATH) else None

    def _jsonl_bundle(z: zipfile.ZipFile):
        from panel_core.backup_storage import add_file, directory
        inst = Path(app.instance_path)
        with directory(inst) as fd:
            names = sorted(os.listdir(fd))
        for name in names:
            p = inst / name
            if p.suffix.lower() in {'.json', '.jsonl'}:
                add_file(z, p, f'instance/{name}')

    def _env_bundle(z: zipfile.ZipFile):
        from panel_core.backup_storage import add_file
        env_path = Path(BASE_DIR) / '.env'
        if env_path.exists() or env_path.is_symlink():
            add_file(z, env_path, 'env/.env', limit=1024*1024, private=True)
        
        if os.environ.get('WG_CONTAINER_ROLE') == 'panel':
            from panel_core.backup_storage import add_file
            saved = Path(app.instance_path) / 'docker-secrets.env'
            if saved.exists() or saved.is_symlink():
                add_file(z, saved, 'env/docker-secrets.env', limit=1024*1024, private=True)

    def _backup_prefs():
        return {"include_wg": True, "send_to_telegram": False}

    def _backup_prefs_load():
        return _json_load(BACKUP_PREFS_FILE, _backup_prefs())

    def _backup_prefs_save(p):
        cur = _backup_prefs_load()
        cur.update({
            "include_wg": bool(p.get("include_wg", cur["include_wg"])),
            "send_to_telegram": bool(p.get("send_to_telegram", cur["send_to_telegram"])),
        })
        _json_save(BACKUP_PREFS_FILE, cur)
        return cur

    def _backup_restore_impl():
        from flask_login import current_user
        from flask_wtf.csrf import validate_csrf
        from wtforms.validators import ValidationError
        from models import AdminAccount
        from reseller_portal.request_guard import reserve
        from hashlib import sha256
        from panel_core.backup_integrity import MAX_TOTAL, CHUNK, verify_archive, validate_restore_files
        from panel_core.backup_encryption import unwrap_upload, BackupEncryptionError
        from panel_core.secure_restore import restore_settings
        from scripts import postgres_restore as recovery, deployment

        if db.engine.dialect.name != 'postgresql':
            return jsonify(ok=False, error='postgresql_required', message='Only PostgreSQL restores are supported.'), 409
        if not current_user.is_authenticated or not getattr(current_user, 'is_admin', False):
            return jsonify(ok=False, error='admin_session_required'), 403
        try:
            validate_csrf(request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token'))
        except ValidationError:
            return jsonify(ok=False, error='csrf_required', message='Refresh the page and try again.'), 400
        if request.form.get('restore_confirmed') != '1':
            return jsonify(ok=False, error='confirmation_required', message='Confirm that you trust this backup and accept the selected recovery scope.'), 400
        actor = current_user.username
        db.session.rollback()
        identity = sha256((request.remote_addr or '?').encode()).hexdigest()
        if not reserve([('admin-security-ip:'+identity,25,900)]):
            return jsonify(ok=False, error='rate_limit', message='Too many security requests. Try again in 15 minutes.'), 429
        account = AdminAccount.query.filter_by(username=actor).first()
        password = request.form.get('restore_password') or ''
        if not account or not password or len(password)>1024 or not account.verify_pw(password):
            return jsonify(ok=False, error='invalid_password', message='Administrator password is incorrect.'), 403
        db.session.rollback()
        if request.form.get('server_settings_mode', 'keep') != 'keep':
            return jsonify(ok=False, error='restore_scope', message='Server settings and existing encryption keys must be kept. Use local maintenance for host changes.'), 400
        f = request.files.get('file')
        if not f or not (f.filename or '').lower().endswith('.zip'):
            return jsonify(ok=False, error='no_file', message='Please upload a .zip backup file.'), 400
        kind = (request.form.get('kind') or 'auto').lower().strip()
        restore_wg = request.form.get('restore_wg') == '1'
        if kind not in ('auto','db','settings','full'):
            return jsonify(ok=False, error='invalid_restore_kind'), 400
        try:
            with tempfile.TemporaryDirectory(prefix='wg-restore-upload-') as staging:
                path = Path(staging) / 'upload.zip'
                with path.open('xb') as target:
                    os.fchmod(target.fileno(), 0o600)
                    total = 0
                    while chunk := f.stream.read(CHUNK):
                        total += len(chunk)
                        if total > MAX_TOTAL:
                            return jsonify(ok=False,error='backup_too_large',message='Backup exceeds the 2 GiB upload limit.'),413
                        target.write(chunk)
                encrypted = unwrap_upload(path)
                with zipfile.ZipFile(path) as archive:
                    integrity = verify_archive(archive)
                    validate_restore_files(archive)
                    names = archive.namelist()
                    has_db = any(n.startswith('db/') and not n.endswith('/') for n in names)
                    has_settings = any(n.startswith('instance/') and not n.endswith('/') for n in names)
                    if kind == 'auto':
                        kind = 'full' if has_db and has_settings else 'db' if has_db else 'settings' if has_settings else 'unknown'
                    if kind == 'unknown' or (kind == 'settings' and not has_settings):
                        raise ValueError('No supported backup content found.')
                    if restore_wg and kind != 'full':
                        raise ValueError('Network recovery requires a compatible Full PostgreSQL backup.')
                    if kind == 'settings':
                        
                        
                        from contextlib import nullcontext
                        native_lock = nullcontext() if os.environ.get('WG_CONTAINER_ROLE') == 'panel' else deployment.deployment_lock(Path(BASE_DIR))
                        with recovery.submission_lock(), native_lock:
                            if recovery.blocked() or recovery.active():
                                raise RuntimeError('Another restore is running or requires review.')
                            restored, skipped = restore_settings(archive, Path(app.instance_path))
                        warnings = ['Protected server settings, tokens, keys, logs and security state were not restored.']
                        if skipped:
                            warnings.append('Skipped protected or unsupported files: ' + ', '.join(skipped))
                        if not encrypted:
                            warnings.append('Legacy plaintext backup: integrity checks do not establish its origin.')
                        return jsonify(ok=True, kind=kind, restored={'db':False,'settings':True,'wg':False,'node_wg':False},
                                       settings_files=restored, warnings=warnings, integrity=integrity,
                                       message='Portable settings restored. Existing server configuration and credentials were kept.')
                if db.engine.url.set(drivername='postgresql+psycopg') != recovery.configured_url():
                    raise RuntimeError('Running database configuration differs from .env; review before restoring.')
                result = recovery.enqueue(path, kind, actor, restore_wg=restore_wg)
                return jsonify(ok=True, queued=True, **result), 202
        except (BackupEncryptionError, ValueError, TypeError, UnicodeError, zipfile.BadZipFile) as exc:
            
            message = str(exc) if isinstance(exc, BackupEncryptionError) else 'Invalid or incompatible backup. Verify its format and recovery scope.'
            return jsonify(ok=False, error='invalid_backup', message=message), 400
        except (RuntimeError, OSError) as exc:
            current_app.logger.warning('Restore preparation failed: %s', type(exc).__name__)
            return jsonify(ok=False, error='restore_unavailable', message='Restore unavailable or requires local review. Check the maintenance status.'), 409

    def _node_backup_wg_zip(node: Node, timeout: int = 25) -> bytes:
        from panel_core.node_client import request_response
        with request_response('GET', node.base_url, '/api/backup/wg', _read_api_key(node),
                              timeout=timeout, stream=True) as response:
            if response.status_code != 200:
                raise RuntimeError('Node backup request failed.')
            raw=bytearray()
            for chunk in response.iter_content(1024**2):
                raw.extend(chunk)
                if len(raw)>64*1024**2:raise ValueError('Node backup exceeds 64 MiB.')
            return bytes(raw)

    def _bundle_node_wg_backups(z: zipfile.ZipFile) -> list[dict]:
        results = []

        nodes = Node.query.order_by(Node.id.asc()).all()

        for node in nodes:
            rec = {
                "node_id": node.id,
                "name": node.name,
                "base_url": node.base_url,
                "ok": False,
                "files": [],
                "env_file": False,
                "error": "",
            }

            try:
                z.writestr(
                    f"nodes/{node.id}/meta.json",
                    json.dumps(
                        {
                            "node_id": node.id,
                            "name": node.name,
                            "base_url": node.base_url,
                            "enabled": bool(node.enabled),
                            "created_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
                        },
                        indent=2,
                    ),
                )

                if not node.enabled:
                    rec["error"] = "node_disabled"
                    results.append(rec)
                    continue

                raw = _node_backup_wg_zip(node)

                if not raw:
                    rec["error"] = "empty_node_backup"
                    results.append(rec)
                    continue

                try:
                    with zipfile.ZipFile(BytesIO(raw), "r") as nz:
                        from panel_core.backup_integrity import verify_archive
                        verify_archive(nz)
                        from panel_core.node_awg_backup import copy_to_panel
                        rec['awg'] = copy_to_panel(nz, z, node.id)
                        members = nz.namelist()

                        for member in members:


                            if member.startswith("wg/") and member.endswith(".conf"):
                                filename = os.path.basename(member)
                                if not filename:
                                    continue

                                data = nz.read(member)
                                z.writestr(f"nodes/{node.id}/wg/{filename}", data)
                                rec["files"].append(filename)
                                continue


                            if member == "env/.env":
                                try:
                                    data = nz.read(member)
                                    if data:
                                        z.writestr(f"nodes/{node.id}/env/.env", data)
                                        rec["env_file"] = True
                                except Exception as e:
                                    current_app.logger.warning(
                                        "Node env backup skipped node=%s url=%s error=%s",
                                        getattr(node, "id", "?"),
                                        getattr(node, "base_url", ""),
                                        e,
                                    )
                                continue

                    rec["files"] = sorted(set(rec["files"]))
                    rec["ok"] = bool(rec["files"] or rec["env_file"] or rec.get("awg", {}).get("managed") or rec.get("awg", {}).get("test"))

                    if not rec["ok"]:
                        rec["error"] = "node_backup_had_no_wg_or_env"

                except zipfile.BadZipFile:
                    rec["error"] = "node_backup_not_zip"
                except Exception as e:
                    rec["error"] = f"node_backup_read_failed: {type(e).__name__}"

            except Exception as e:
                rec["error"] = type(e).__name__
                current_app.logger.warning("Node backup failed node=%s error=%s",getattr(node,"id","?"),type(e).__name__)

            results.append(rec)

        return results

    def _node_wg_payloads_zip(
        z: zipfile.ZipFile,
        names: list[str],
    ) -> dict[int, dict]:
        payloads: dict[int, dict] = {}

        for member in names:

            match = re.match(
                r'^nodes/(\d+)/wg/([^/]+\.conf)$',
                member,
            )

            if match:
                node_id = int(match.group(1))
                filename = os.path.basename(
                    match.group(2)
                )

                try:
                    text = z.read(member).decode(
                        'utf-8',
                        'replace',
                    )
                except Exception:
                    continue

                payload = payloads.setdefault(
                    node_id,
                    {
                        'files': {},
                        'env_file': None,
                    },
                )

                payload['files'][filename] = text
                continue


            match = re.match(
                r'^nodes/(\d+)/env/\.env$',
                member,
            )

            if match:
                node_id = int(match.group(1))

                try:
                    text = z.read(member).decode(
                        'utf-8',
                        'replace',
                    )
                except Exception:
                    continue

                payload = payloads.setdefault(
                    node_id,
                    {
                        'files': {},
                        'env_file': None,
                    },
                )

                payload['env_file'] = text

        return payloads

    def _restore_node_wg_zip(
        z: zipfile.ZipFile,
        names: list[str],
    ) -> list[dict]:
        payloads = _node_wg_payloads_zip(
            z,
            names,
        )

        results = []

        for node_id, payload in payloads.items():
            node = db.session.get(
                Node,
                node_id,
            )

            files = payload.get('files') or {}
            env_file = payload.get('env_file')

            rec = {
                'node_id': node_id,
                'ok': False,
                'files': sorted(files.keys()),
                'env_file': bool(env_file),
                'error': '',
            }

            if not node:
                rec['error'] = (
                    'node_not_found_in_current_db'
                )
                results.append(rec)
                continue

            try:
                from panel_core.node_client import validate_base_url
                saved=json.loads(z.read(f'nodes/{node_id}/meta.json'))
                if (not isinstance(saved,dict) or saved.get('node_id')!=node_id or
                        validate_base_url(saved.get('base_url'))!=validate_base_url(node.base_url)):
                    raise ValueError('Node identity changed; restore manually after verifying the destination.')
                from panel_core.node_client import request_response
                with request_response('POST', node.base_url, '/api/backup/wg/restore', _read_api_key(node),
                                      payload={'files': files, 'env_file': env_file, 'bring_up': False},
                                      timeout=35) as response:
                    body=response.json()
                    if response.status_code!=200 or not isinstance(body,dict) or body.get('ok') is not True:
                        rec['error']='Node restore not confirmed (HTTP '+str(response.status_code)+').'
                    else:
                        rec['ok']=True

            except Exception as exc:
                rec['error']='Node restore not confirmed: '+type(exc).__name__

            results.append(rec)

        return results

    def _load_backup_schedule():
        d = _json_load(
            BACKUP_SCHEDULE_FILE,
            {},
        )

        return {
            "enabled": bool(
                d.get("enabled", False)
            ),
            "freq": d.get(
                "freq",
                "daily",
            ),
            "time": d.get(
                "time",
                "03:00",
            ),

            "timezone": _panel_timezone_name(),

            "dow": list(
                map(
                    str,
                    d.get("dow", []),
                )
            ),
            "dom": int(
                d.get("dom", 1)
            ),
            "cron": d.get(
                "cron",
                "",
            ),
            "keep": int(
                d.get("keep", 7)
            ),
            "include_wg": bool(
                d.get("include_wg", True)
            ),
            "send_to_telegram": bool(
                d.get(
                    "send_to_telegram",
                    False,
                )
            ),

            "telegram_chat_id": str(
                d.get(
                    "telegram_chat_id",
                    "",
                )
                or ""
            ).strip(),
        }

    def _save_backup_schedule(partial: dict):
        cur = _load_backup_schedule()

        cur.update({
            "enabled": bool(
                partial.get(
                    "enabled",
                    cur["enabled"],
                )
            ),
            "freq": (
                partial.get("freq")
                or cur["freq"]
            ).lower(),
            "time": (
                partial.get("time")
                or cur["time"]
            ),

            "timezone": _panel_timezone_name(),

            "dow": [
                str(x)
                for x in (
                    partial.get("dow")
                    or cur["dow"]
                    or []
                )
            ],
            "dom": int(
                partial.get("dom")
                or cur["dom"]
                or 1
            ),
            "cron": (
                partial.get("cron")
                or cur["cron"]
            ).strip(),
            "keep": max(
                1,
                int(
                    partial.get("keep")
                    or cur["keep"]
                    or 7
                ),
            ),
            "include_wg": bool(
                partial.get(
                    "include_wg",
                    cur["include_wg"],
                )
            ),
            "send_to_telegram": bool(
                partial.get(
                    "send_to_telegram",
                    cur["send_to_telegram"],
                )
            ),

            "telegram_chat_id": str(
                partial.get(
                    "telegram_chat_id",
                    cur.get(
                        "telegram_chat_id",
                        "",
                    ),
                )
                or ""
            ).strip(),
        })

        if not cur["send_to_telegram"]:
            cur["telegram_chat_id"] = ""

        _json_save(
            BACKUP_SCHEDULE_FILE,
            cur,
        )

        return cur

    def _load_backup_last():
        return _json_load(BACKUP_LAST_FILE, {})

    def _record_backup(kind: str, when_ts: int | None = None):

        last = _load_backup_last()
        if when_ts is None:
            iso = datetime.utcnow().isoformat(timespec='seconds') + 'Z'
        else:
            from datetime import timezone
            iso = datetime.fromtimestamp(int(when_ts), tz=timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
        last[f"{kind}_last"] = iso
        _json_save(BACKUP_LAST_FILE, last)

    def _backup_slot_datetime(
        slot: str,
        schedule: dict,
    ):
        raw = str(
            slot or ""
        ).strip()

        if ":" not in raw:
            return None

        _frequency, timestamp_text = (
            raw.split(
                ":",
                1,
            )
        )

        try:
            parsed = datetime.fromisoformat(
                timestamp_text
            )
        except Exception:
            return None

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=_panel_timezone()
            )

        return parsed

    return {
        '_save_autobackup': _save_autobackup,
        '_db_path': _db_path,
        '_jsonl_bundle': _jsonl_bundle,
        '_env_bundle': _env_bundle,
        '_backup_prefs': _backup_prefs,
        '_backup_prefs_load': _backup_prefs_load,
        '_backup_prefs_save': _backup_prefs_save,
        '_backup_restore_impl': _backup_restore_impl,
        '_node_backup_wg_zip': _node_backup_wg_zip,
        '_bundle_node_wg_backups': _bundle_node_wg_backups,
        '_node_wg_payloads_zip': _node_wg_payloads_zip,
        '_restore_node_wg_zip': _restore_node_wg_zip,
        '_load_backup_schedule': _load_backup_schedule,
        '_save_backup_schedule': _save_backup_schedule,
        '_load_backup_last': _load_backup_last,
        '_record_backup': _record_backup,
        '_backup_slot_datetime': _backup_slot_datetime,
    }
