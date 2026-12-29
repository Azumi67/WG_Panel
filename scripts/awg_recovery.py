"""Offline local AWG reconstruction from a trusted full backup.

Run from the installed panel with its virtualenv. The PostgreSQL database must
already have been restored and all panel writers must be stopped. This command
never imports binaries, executes archived hooks, replaces existing interfaces,
or starts a restored tunnel.
"""
import argparse
import json
import ipaddress
import os
import subprocess
import zipfile
from pathlib import Path

from agent import awg_interfaces as awg, protocols
from panel_core import awg_backup as backup
from panel_core.backup_integrity import verify_archive
from scripts import deployment, postgres_restore, startup_upgrade


def load_reconstruction(archive, execute, environ=None):
    rows = backup.inspect(archive)
    if not rows:
        raise ValueError('Backup contains no managed local AWG interfaces.')
    backup.validate_database_snapshot(archive, execute, environ)
    metadata = json.loads(archive.read(backup.META))
    inventory = protocols.capabilities()['amneziawg']
    if any(row['generation'] != inventory['prepared_generation'] for row in rows):
        raise RuntimeError('Prepare the matching managed AWG generation first.')
    saved = metadata.get('prepared_release') or {}
    if saved and saved != inventory['prepared_release']:
        raise RuntimeError('Installed AWG release differs from the backup.')
    public_keys={r[0]:r[1] for r in execute('SELECT name,public_key FROM interface_config WHERE node_id IS NULL')}
    result=[]
    for row in rows:
        name=row['name']
        files={f:archive.read(f'awg/{name}/{f}') for f in backup.FILES}
        record,key,peers,enabled=backup.validate_record(name,files)
        binary=str(protocols.ROOT/record['generation']/'bin'/'awg')
        if awg.command(binary,'pubkey',input=key+'\n') != public_keys.get(name):
            raise RuntimeError('AWG public key differs from the restored database.')
        runtime,panel=awg.managed_configs(record,key)
        
        result.append((row,record,{'config.json':json.dumps(record)+'\n','private.key':key+'\n',
                                    'panel.conf':backup.peer_config(panel,peers).decode(),
                                    'runtime.conf':backup.peer_config(runtime,peers,set(enabled)).decode()}))
    return result


def offline_preflight():
    from scripts import easy_postgres_migrate
    if os.geteuid()!=0 or Path('/.dockerenv').exists() or not startup_upgrade.standard_panel():
        raise RuntimeError('Use a standard root systemd WG Panel installation over SSH.')
    if startup_upgrade.active_maintenance() or startup_upgrade.manual_migration_running() or postgres_restore.active() or postgres_restore.blocked() or protocols.job_active():
        raise RuntimeError('Another maintenance operation is active or requires review.')
    services,timers=easy_postgres_migrate.discover_active_units()
    if services or timers:
        raise RuntimeError('Stop panel services, bots, workers and watchdog timer before reconstructing AWG.')
    for name in (*deployment.PANEL_UNITS,*deployment.WORKER_UNITS,deployment.WATCHDOG,startup_upgrade.WATCHDOG_SERVICE):
        state=startup_upgrade.info(name)
        if state.get('LoadState')!='not-found' and state.get('ActiveState') not in ('inactive','failed'):
            raise RuntimeError('A panel service is still active or its status cannot be checked.')


def reconstruct(items, *, restore_boot=False):
    root=awg.directory()
    if any(p.name!='.lock' for p in root.iterdir()) or any(awg.SYSTEMD.glob(awg.PREFIX+'*.service')):
        raise RuntimeError('AWG recovery requires an empty interface catalog and no AWG services. Existing data will not be overwritten.')
    records=[]
    for row,record,files in items:
        name=record['name']
        if not awg.service_absent(name):
            raise RuntimeError('An existing systemd unit uses this AWG interface name.')
        if any(other['port']==record['port'] or ipaddress.ip_interface(other['address']).network.overlaps(ipaddress.ip_interface(record['address']).network) for other in records):
            raise ValueError('AWG backup contains overlapping interfaces.')
        awg.conflict(record)
        if not Path('/sys/class/net',record['egress']).exists():
            raise RuntimeError('Saved outbound network adapter does not exist. Review the destination host first.')
        records.append(record)
    created_dirs=[]; created_units=[]; enabled_units=[]
    marker=root/'.recovery-in-progress'
    awg.put(marker,json.dumps({'interfaces':[r['name'] for r in records]})+'\n',0o600)
    try:
        for row,record,files in items:
            name=record['name']; directory=root/name; service=awg.SYSTEMD/awg.unit(name)
            directory.mkdir(mode=0o700);created_dirs.append(directory)
            for file,content in files.items():
                awg.put(directory/file,content,0o600)
            awg.put(service,awg.unit_contents(record),0o644);created_units.append(service)
        awg.command('systemctl','daemon-reload')
        for row,record,_ in items:
            awg.service_owned(record)
            if restore_boot and row['boot']=='enabled':
                enabled_units.append(awg.unit(record['name']))
                awg.command('systemctl','enable',awg.unit(record['name']),timeout=20)
        marker.unlink()
    except BaseException:
        try:
            for service in reversed(enabled_units):
                awg.command('systemctl','disable',service,timeout=20)
            for service in created_units:
                service.unlink(missing_ok=True)
            for directory in created_dirs:
                for name in backup.FILES:
                    (directory/name).unlink(missing_ok=True)
                directory.rmdir()
            awg.command('systemctl','daemon-reload')
            marker.unlink(missing_ok=True)
        except Exception:
            raise RuntimeError('AWG reconstruction cleanup needs manual review. Keep panel writers stopped.') from None
        raise
    return [r['name'] for r in records]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=Path)
    parser.add_argument('--restore',action='store_true',help='Reconstruct files and service units on an empty AWG host.')
    parser.add_argument('--confirm-empty-host',action='store_true')
    parser.add_argument('--restore-boot',action='store_true',help='Restore enabled-at-boot flags; does not start tunnels now.')
    args=parser.parse_args()
    try:
        with zipfile.ZipFile(args.archive) as archive:
            integrity=verify_archive(archive)
            rows=backup.inspect(archive)
            if not args.restore:
                print(json.dumps({'integrity':integrity,'interfaces':rows},indent=2));return
            if not args.confirm_empty_host or integrity!='sha256-checked':
                raise RuntimeError('Use an integrity-checked trusted backup and explicitly confirm the empty host.')
            with deployment.deployment_lock(protocols.PANEL_ROOT):
                offline_preflight()
                url=postgres_restore.configured_url()
                postgres_restore.verify_no_sessions(url,url.database)
                postgres_restore.check_keys(archive)
                engine=postgres_restore.engine_for(url)
                try:
                    from sqlalchemy import text
                    with engine.connect() as conn:
                        from dotenv import dotenv_values
                        env = dotenv_values(postgres_restore.ROOT / '.env', interpolate=False)
                        items=load_reconstruction(archive,lambda sql:conn.execute(text(sql)),env)
                finally:
                    engine.dispose()
                postgres_restore.verify_no_sessions(url,url.database)
                names=reconstruct(items,restore_boot=args.restore_boot)
                print('Reconstructed stopped AWG interfaces: '+', '.join(names)+'. Review configuration and start them manually.')
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError,zipfile.BadZipFile) as exc:
        parser.exit(1,'AWG recovery stopped: '+(str(exc) if isinstance(exc,(ValueError,RuntimeError)) else type(exc).__name__)+'\n')


if __name__=='__main__':main()
