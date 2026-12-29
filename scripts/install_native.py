"""Fresh native setup and narrowly scoped upgrade prerequisites.
Never provision over an existing PostgreSQL database or regenerate old keys.
"""
import base64
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.permission_policy import trusted_root
from scripts.runtime_upgrade import clean_env, ensure_os

BACKUP_PASSWORD=Path('/etc/wgpanel/backup-password')


def backup_password(*, existing=None):
    """Initialize an independent password only when no previous one is expected."""
    import io
    from panel_core.backup_storage import open_file,atomic_write
    existing=existing or {}
    if BACKUP_PASSWORD.exists() or BACKUP_PASSWORD.is_symlink():
        with open_file(BACKUP_PASSWORD,private=True,limit=1026) as stream:
            if not 16<=len(stream.read().rstrip(b"\r\n"))<=1024:
                raise RuntimeError("Invalid existing backup password.")
        return False
    if existing.get('WG_BACKUP_ENCRYPTION_REQUIRED')=='1' or existing.get('WG_FIELD_ENCRYPTION_KEY'):
        raise RuntimeError('Existing encryption configuration requires the original backup password.')
    atomic_write(BACKUP_PASSWORD,io.BytesIO((secrets.token_urlsafe(36)+"\n").encode()),limit=1026,exclusive=True)
    return True


def pg_admin(sql):
    result=subprocess.run(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-qAt','-v','ON_ERROR_STOP=1','-d','postgres'],
        input=sql,text=True,capture_output=True,env=clean_env(),timeout=60)
    if result.returncode: raise RuntimeError('Local PostgreSQL administration failed; see database journal.')
    return result.stdout.strip()


def pending_fresh_url(path):
    """Only accept the exact URL format emitted by this installer."""
    from panel_core.backup_storage import open_file
    try:
        with open_file(path, private=True, limit=1024) as stream:
            value = stream.read().decode('ascii').strip()
    except FileNotFoundError:
        return None
    if not re.fullmatch(r'postgresql\+psycopg://wgpanel:[A-Za-z0-9_-]{48}@127\.0\.0\.1:5432/wgpanel', value):
        raise RuntimeError('Invalid pending fresh PostgreSQL configuration; review before continuing.')
    return value


def verify_empty_fresh_database(url):
    """Never recover a missing .env by regenerating keys for an occupied DB."""
    password = url.split('://wgpanel:', 1)[1].split('@', 1)[0]
    sql = """SELECT CASE WHEN current_user='wgpanel' AND current_database()='wgpanel'
        AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolcanlogin
                    AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
                    AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid))
        AND EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database()
                    AND pg_get_userbyid(datdba)=current_user)
        AND NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('public','pg_catalog','information_schema')
                        AND nspname NOT LIKE 'pg_toast%')
        AND NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname='public')
        AND NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                        WHERE n.nspname='public')
        AND NOT EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace
                        WHERE n.nspname='public')
        AND NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname <> 'plpgsql')
        THEN 'ready' ELSE 'review' END;"""
    result = subprocess.run(['/usr/bin/psql','-X','-qAt','-w','-v','ON_ERROR_STOP=1',
        '-h','127.0.0.1','-p','5432','-U','wgpanel','-d','wgpanel'],
        input=sql,text=True,capture_output=True,env={**clean_env(),'PGPASSWORD':password},timeout=30)
    if result.returncode or result.stdout.strip() != 'ready':
        raise RuntimeError('Pending database cannot be verified as empty and installer-owned. Preserve original credentials and review manually.')


def fresh_database(root):
    """Create a uniquely owned DB and persist the URL BEFORE creating its role.
    Called only after the user selects fresh local setup, never during upgrade.
    """
    root=Path(root)
    if (root/'.env').exists() or (root/'.env').is_symlink():
        raise RuntimeError('Existing environment: preserve the configured database.')
    ensure_os('panel',fresh=True)
    subprocess.run(['/usr/bin/systemctl','start','postgresql'],check=True,timeout=90,env=clean_env())
    from panel_core.backup_storage import atomic_write, directory
    import io
    with directory(root/'instance',create=True,private=True): pass
    path=root/'instance/fresh-postgres-url'
    url=pending_fresh_url(path)
    role_exists=bool(pg_admin("SELECT 1 FROM pg_roles WHERE rolname='wgpanel';"))
    db_exists=bool(pg_admin("SELECT 1 FROM pg_database WHERE datname='wgpanel';"))
    if role_exists or db_exists:
        if not url or not (role_exists and db_exists):
            raise RuntimeError('Existing or partially created wgpanel database/role found. Preserve the original DATABASE_URL and review manually.')
        verify_empty_fresh_database(url)
    else:
        if url is None:
            password=secrets.token_urlsafe(36)
            url='postgresql+psycopg://wgpanel:'+quote(password,safe='')+'@127.0.0.1:5432/wgpanel'
            atomic_write(path,io.BytesIO((url+'\n').encode()),exclusive=True)
        else:
            password=url.split('://wgpanel:',1)[1].split('@',1)[0]
        pg_admin("CREATE ROLE wgpanel LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"';")
        pg_admin('CREATE DATABASE wgpanel OWNER wgpanel;')
        verify_empty_fresh_database(url)
    subprocess.run(['/usr/bin/systemctl','enable','postgresql'],check=True,timeout=60,env=clean_env())
    return url


def fresh_flags(values):
    if not values.get('WG_FIELD_ENCRYPTION_KEY'):
        values['WG_FIELD_ENCRYPTION_KEY']=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    values.setdefault('WG_ENCRYPT_ADMIN_TELEGRAM_TOKEN','1')
    values.setdefault('WG_BACKUP_ENCRYPTION_REQUIRED','1')
    values.setdefault('WG_DB_REQUIRE_RESTRICTED_ROLE','1')
    return values


if __name__=='__main__':
    if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!='os' or sys.argv[2] not in ('panel','node'):
        raise SystemExit('Usage: root install_native.py os panel|node')
    ensure_os(sys.argv[2],fresh=True)
