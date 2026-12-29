"""Run only signed schema migrations against an isolated upgrade database."""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def dependencies():
    from importlib.metadata import version
    from packaging.requirements import Requirement
    import subprocess
    for name in ('requirements.txt', 'requirements-postgres.txt'):
        for line in (ROOT / name).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith(('#', '--')):
                continue
            req = Requirement(line.rstrip('\\').strip())
            if req.marker and not req.marker.evaluate():
                continue
            if not req.specifier.contains(version(req.name), prereleases=True):
                raise RuntimeError('Target dependency is not installed: ' + req.name)
            if req.name.lower() == 'psycopg' and 'binary' in req.extras:
                if version('psycopg-binary') != version('psycopg'):
                    raise RuntimeError('PostgreSQL driver binary version mismatch.')
    subprocess.run([sys.executable, '-I', '-m', 'pip', 'check'], check=True, timeout=60)


def schema(expected):
    if not re.fullmatch(r'wg_upgrade_[a-f0-9]{24}', expected):
        raise RuntimeError('Expected a private staging database.')
    from dotenv import dotenv_values
    env = dotenv_values(ROOT / '.env', interpolate=False)
    if any(v is None for v in env.values()):
        raise RuntimeError('Invalid staged environment.')
    for key in tuple(os.environ):
        if key not in ('PATH', 'HOME', 'LANG', 'LC_ALL', 'TZ'):
            os.environ.pop(key, None)
    os.environ.update(env)
    os.environ.update(WG_BACKGROUND_ROLE='maintenance', WG_DB_POOL_ROLE='maintenance', WG_AUTO_UPGRADE='0')
    from sqlalchemy import create_engine, text, inspect
    from sqlalchemy.engine import make_url
    from panel_core.postgres_security import normalize_database_url
    url = make_url(normalize_database_url(env['DATABASE_URL'])[0])
    if url.database != expected or url.host not in ('127.0.0.1', 'localhost', '::1') or url.query:
        raise RuntimeError('Staging database mismatch.')
    engine = create_engine(url, hide_parameters=True)
    try:
        with engine.connect() as conn:
            if conn.execute(text('SELECT current_database()')).scalar_one() != expected:
                raise RuntimeError('Staging database mismatch.')
    finally:
        engine.dispose()
    import app as panel
    from panel_core.field_encryption import configured_key
    from scripts.credential_migration import migrate
    with panel.app.app_context():
        if panel.db.engine.url.database != expected:
            raise RuntimeError('Application database differs from staging.')
        
        from reseller_portal.database import schema_lock
        from panel_core.field_encryption import ensure_schema
        with schema_lock(panel.db.engine):
            panel.db.create_all()
            panel._admin_columns()
            with panel.db.engine.begin() as connection:
                ensure_schema(connection)
            panel._peer_schema()
            panel._interface_schema()
            panel._shortlink_schema()
        panel.db.session.remove()
        panel.db.engine.dispose()
        with panel.db.engine.begin() as conn:
            inspector = inspect(conn)
            for table in panel.db.metadata.tables.values():
                if set(table.columns.keys()) - {c['name'] for c in inspector.get_columns(table.name)}:
                    raise RuntimeError('Incomplete staged schema: ' + table.name)
            migrate(conn, configured_key(env))
        panel.db.session.remove()
        panel.db.engine.dispose()


if __name__ == '__main__':
    if sys.argv[1:] == ['dependencies']:
        dependencies()
    elif len(sys.argv) == 3 and sys.argv[1] == 'schema':
        schema(sys.argv[2])
    else:
        raise SystemExit('Invalid staging command.')
