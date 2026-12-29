"""Offline credential storage maintenance. Never prints keys or row contents."""
import argparse
import getpass
import json
import os
import re
import stat
import tempfile
from pathlib import Path

from panel_core.backup_encryption import configured_password, initialize_password
from panel_core.field_encryption import VARIABLE, configured_key, generate_key, verify_database
from scripts.credential_migration import migrate, require_no_sessions

ROOT = Path(__file__).resolve().parents[1]


def native_root():
    if os.geteuid() != 0 or Path('/.dockerenv').exists() or os.getenv('WG_CONTAINER_ROLE'):
        raise RuntimeError('Run from a standard native systemd installation as root over SSH.')


def private_environment():
    from dotenv import dotenv_values
    path = ROOT / '.env'
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1:
        raise RuntimeError('The existing .env must be a regular root-owned private file (0600).')
    raw = path.read_bytes()
    if len(re.findall(rb'(?m)^\s*(?:export\s+)?WG_FIELD_ENCRYPTION_KEY\s*=', raw)) > 1:
        raise RuntimeError('Duplicate field-key settings require manual review; no key will be changed.')
    env = dotenv_values(path, interpolate=False)
    if VARIABLE in os.environ and os.environ[VARIABLE] != (env.get(VARIABLE) or ''):
        raise RuntimeError('Field-key environment override differs from the private .env. Review configuration.')
    return path, env


def offline_preflight():
    from scripts import deployment, startup_upgrade, postgres_restore, easy_postgres_migrate
    from dotenv import dotenv_values
    from scripts.major_upgrade import require_idle
    require_idle(ROOT)
    if not startup_upgrade.standard_panel():
        raise RuntimeError('Custom installation requires manual maintenance review.')
    if startup_upgrade.active_maintenance() or startup_upgrade.manual_migration_running() or postgres_restore.active() or postgres_restore.blocked():
        raise RuntimeError('Another maintenance operation is active or requires review.')
    services, timers = easy_postgres_migrate.discover_active_units()
    if services or timers:
        raise RuntimeError('Stop all panel, bot, worker and watchdog services/timers first. Leave VPN interfaces running.')
    for unit in (*deployment.PANEL_UNITS, *deployment.WORKER_UNITS, deployment.WATCHDOG, startup_upgrade.WATCHDOG_SERVICE):
        state = startup_upgrade.info(unit)
        if state.get('LoadState') != 'not-found' and state.get('ActiveState') not in ('inactive', 'failed'):
            raise RuntimeError('A panel service is active or cannot be verified stopped.')
    
    for unit in (startup_upgrade.PANEL, *startup_upgrade.WORKERS):
        startup_upgrade.verify_unit_database(unit, easy_postgres_migrate)
        state = startup_upgrade.info(unit)
        if state.get('LoadState') != 'loaded':
            continue
        if re.search(r'(?:^|\s)"?WG_FIELD_ENCRYPTION_KEY=', state.get('Environment', '')):
            raise RuntimeError('A service overrides the field encryption key. Review its configuration.')
        for entry in re.findall(r'(/[^\s()]+)', state.get('EnvironmentFiles', '')):
            path = Path(entry)
            if path.resolve() != (ROOT / '.env').resolve() and path.is_file() and VARIABLE in dotenv_values(path, interpolate=False):
                raise RuntimeError('An additional service environment file defines the field key. Review configuration.')
    if configured_password() is None:
        raise RuntimeError('Configure a private backup password and verify recovery before activating field encryption.')


def append_key(path):
    
    original = path.read_bytes()
    fd, temp = tempfile.mkstemp(prefix='.field-key-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as output:
            fd = -1
            replacement = (VARIABLE + '=' + generate_key() + '\n').encode('ascii')
            
            entries = original.splitlines(keepends=True)
            kept = [line for line in entries if not re.match(rb'^\s*(?:export\s+)?WG_FIELD_ENCRYPTION_KEY\s*=', line)]
            content = b''.join(kept)
            output.write(content)
            if content and not content.endswith(b'\n'):
                output.write(b'\n')
            output.write(replacement)
            output.flush()
            os.fsync(output.fileno())
        if path.is_symlink() or path.read_bytes() != original:
            raise RuntimeError('Environment changed during maintenance. No key was replaced.')
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if fd >= 0: os.close(fd)
        Path(temp).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('backup-password', 'check', 'init-field-key', 'encrypt-fields', 'encrypt-telegram'))
    parser.add_argument('--confirm-backup', action='store_true', help='Confirm a verified recoverable pre-migration backup is stored securely.')
    parser.add_argument('--container-offline', action='store_true', help='Explicit maintenance container; stop all panel/worker/bot containers before use.')
    args = parser.parse_args()
    try:
        container = args.container_offline
        if container:
            if os.geteuid() != 0 or not Path('/.dockerenv').exists() or os.getenv('WG_CONTAINER_ROLE') != 'panel':
                raise RuntimeError('Use a dedicated stopped-panel maintenance container as root.')
        else:
            native_root()
        if args.action == 'backup-password':
            if not os.isatty(0):
                raise RuntimeError('A private interactive terminal is required.')
            password = getpass.getpass('New backup password (at least 16 bytes): ').encode('utf-8')
            if getpass.getpass('Confirm backup password: ').encode('utf-8') != password:
                raise RuntimeError('Passwords do not match.')
            initialize_password(password)
            print('Backup password initialized. Keep a separate offline recovery copy. Existing archives are unchanged.')
            return 0
        if container:
            from sqlalchemy import create_engine
            from sqlalchemy.pool import NullPool
            from panel_core.postgres_security import normalize_database_url, connection_options
            from docker.saved_env import read_saved
            saved = read_saved(ROOT / 'instance' / 'docker-secrets.env')
            env = dict(os.environ)
            for name in (VARIABLE, 'FERNET_KEY'):
                if saved.get(name) and env.get(name) and saved[name] != env[name]:
                    raise RuntimeError('Container encryption key differs from persisted state; no key was changed.')
                if saved.get(name):
                    env[name] = saved[name]
            path = None
            url, _ = normalize_database_url(env.get('DATABASE_URL', ''))
            def make_engine():
                return create_engine(url, poolclass=NullPool, hide_parameters=True,
                                     connect_args=connection_options(url, 'maintenance'))
        else:
            from scripts import deployment, postgres_restore
            path, env = private_environment()
            
            url = postgres_restore.configured_url()
            def make_engine():
                return postgres_restore.engine_for(url)
        key = configured_key(env)
        if args.action == 'check':
            engine = make_engine()
            try:
                with engine.connect() as conn:
                    print(json.dumps({'key_configured': key is not None, 'authenticated': verify_database(conn, key)}, indent=2))
            finally: engine.dispose()
            return 0
        if not args.confirm_backup:
            raise RuntimeError('A verified recovery backup is required; explicitly supply --confirm-backup.')
        from contextlib import nullcontext
        lock = nullcontext() if container else deployment.deployment_lock(ROOT)
        with lock:
            if container:
                if configured_password() is None:
                    raise RuntimeError('Initialize a private backup password and verify recovery before migration.')
                if args.action == 'init-field-key':
                    raise RuntimeError('Configure one independent key outside Docker, then pass the same key to every DB-using container.')
            else:
                offline_preflight()
                postgres_restore.verify_no_sessions(url, url.database)
            engine = make_engine()
            try:
                if args.action == 'init-field-key':
                    if key is not None:
                        raise RuntimeError('A field key already exists. It will not be replaced.')
                    with engine.connect() as conn:
                        require_no_sessions(conn)
                        verify_database(conn, None)
                    append_key(path)
                    print('Independent field key created in the private .env. Store a secure offline copy before proceeding.')
                elif args.action == 'encrypt-telegram':
                    from panel_core.telegram_token_storage import load_settings, save_settings
                    with engine.connect() as conn:
                        require_no_sessions(conn)
                    settings_path = ROOT / 'instance' / 'telegram_settings.json'
                    if settings_path.exists():
                        settings = load_settings(settings_path, env)
                        save_settings(settings_path, settings, env, force=True)
                        if load_settings(settings_path, env) != settings:
                            raise RuntimeError('Telegram settings verification failed. Review recovery material.')
                    print('Administrator Telegram settings checked and encrypted where a token is present.')
                else:
                    if key is None:
                        raise RuntimeError('Initialize the independent field key first.')
                    with engine.begin() as conn:
                        result = migrate(conn, key)
                    
                    from panel_core.private_json import save_private_json
                    try:
                        save_private_json(ROOT / 'instance' / 'credential-migration.json', {'committed': True, **result})
                    except OSError:
                        print('Database migration committed; writing the advisory journal failed. Run check to confirm.')
                    print(json.dumps({'committed': True, **result}, indent=2))
            finally:
                engine.dispose()
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        
        
        from panel_core.field_encryption import FieldEncryptionError
        from panel_core.backup_encryption import BackupEncryptionError
        if isinstance(exc, (FieldEncryptionError, BackupEncryptionError)) or type(exc) is RuntimeError:
            print('Storage maintenance stopped: ' + str(exc))
        else:
            print('Storage maintenance stopped: ' + type(exc).__name__)
        return 1
    except Exception:
        print('Storage maintenance stopped. Verify database access, service state and key compatibility. No key data was printed.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
