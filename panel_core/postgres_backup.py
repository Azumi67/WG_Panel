

from contextlib import contextmanager
from pathlib import Path
import os
import re
import subprocess
import tempfile
from sqlalchemy.engine import make_url, URL


@contextmanager
def postgres_dump(sqlalchemy_url, timeout=180, snapshot=None):
    from panel_core.postgres_security import normalize_database_url, mode
    raw, local = normalize_database_url(sqlalchemy_url.render_as_string(hide_password=False) if isinstance(sqlalchemy_url, URL) else sqlalchemy_url)
    url = make_url(raw)
    if mode('WG_DB_REQUIRE_VERIFIED_TLS') == '1' and not local:
        url = url.update_query_dict({'sslmode': 'verify-full', 'gssencmode': 'disable'})
    if url.get_backend_name() != 'postgresql':
        raise ValueError('Expected PostgreSQL connection')
    if snapshot is not None and not re.fullmatch(r'[0-9A-Fa-f-]{1,80}',snapshot):
        raise ValueError('Invalid PostgreSQL snapshot reference.')
    if not url.database:
        raise ValueError('No PostgreSQL database specified')
    safe = URL.create(drivername='postgresql', username=url.username, password=None,
                      host=url.host, port=url.port, database=url.database, query=url.query)

    conninfo = safe.render_as_string(hide_password=False)
    env = {k: v for k,v in os.environ.items() if k not in {'PGHOSTADDR','PGSERVICE','PGSERVICEFILE','PGHOST','PGPORT','PGDATABASE','PGUSER','PGOPTIONS','PGPASSWORD'}}
    env['PGCONNECT_TIMEOUT'] = '5'
    if url.password is not None:
        env['PGPASSWORD'] = url.password
    fd, destination = tempfile.mkstemp(prefix='wgpanel_pg_dump_',suffix='.dump')
    os.close(fd)
    os.chmod(destination,0o600)
    try:
        try:
            result = subprocess.run(
                ['pg_dump','--format=custom','--no-owner','--no-acl','--no-password','--no-tablespaces','--dbname='+conninfo,
                 '--file='+destination, *(['--snapshot='+snapshot] if snapshot else [])], env=env, capture_output=True, text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            raise RuntimeError('pg_dump not installed: install postgresql-client') from exc
        if result.returncode:

            raise RuntimeError('pg_dump failed; check PostgreSQL access, client version and server logs')
        if not Path(destination).stat().st_size:
            raise RuntimeError('pg_dump produced an empty file')
        try:
            listing=subprocess.run(['pg_restore','--list',destination],capture_output=True,timeout=30,check=False)
        except FileNotFoundError as exc:
            raise RuntimeError('pg_restore not installed: install postgresql-client') from exc
        if listing.returncode or not listing.stdout:
            raise RuntimeError('PostgreSQL archive table of contents could not be read')
        yield destination
    finally:
        try:os.unlink(destination)
        except FileNotFoundError:pass
