"""Inspect or reconstruct stopped managed node AWG interfaces from a trusted archive."""
import argparse
import getpass
import json
import os
import socket
import subprocess
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile, BadZipFile

from agent import awg_interfaces as awg, protocols
from agent.awg_customers import validate_peer_inventory
from panel_core import awg_backup as backup, node_awg_backup as node_backup
from panel_core.backup_integrity import verify_archive, add_integrity
from panel_core.backup_encryption import opened_backup, encrypt, validate_password
from scripts import deployment
from scripts.awg_recovery import reconstruct


def extract(archive, node_id=None):
    if verify_archive(archive) != 'sha256-checked':
        raise ValueError('Use a trusted archive with SHA-256 integrity metadata.')
    if node_id is None:
        if 'meta/node.json' not in archive.namelist():
            raise ValueError('Select the node ID for a full panel backup.')
        identity=json.loads(archive.read('meta/node.json'))
        prefix=''
    else:
        if type(node_id) is not int or node_id<=0:
            raise ValueError('Invalid node ID.')
        prefix=f'nodes/{node_id}/'
        identity=json.loads(archive.read(prefix+'meta.json'))
        if identity.get('node_id')!=node_id:
            raise ValueError('Node identity does not match the selected archive.')
    buffer=BytesIO()
    with ZipFile(buffer,'w') as nested:
        for name in archive.namelist():
            if not name.startswith(prefix):continue
            relative=name[len(prefix):]
            if relative in (backup.META,node_backup.META) or relative.startswith(('awg/','awg-test/')):
                nested.writestr(relative,archive.read(name))
    with ZipFile(buffer) as nested:
        inventory=node_backup.inspect(nested)
        if not inventory['supported']:
            raise ValueError('No node AWG archive inventory.')
    return identity,buffer,inventory


def export_node(archive, node_id, destination, password):
    if type(node_id) is not int or node_id <= 0:
        raise ValueError('Select a positive source node ID.')
    identity, buffer, inventory = extract(archive, node_id)
    if not inventory['managed']:
        raise ValueError('No managed AWG interfaces to export.')
    prefix = f'nodes/{node_id}/'
    scoped = BytesIO()
    with ZipFile(buffer) as nested, ZipFile(scoped, 'w') as result:
        result.writestr(prefix+'meta.json', json.dumps({'node_id':node_id,'name':identity.get('name','')}))
        for name in node_backup.members(nested):
            result.writestr(prefix+name, nested.read(name))
        add_integrity(result)
    scoped.seek(0)
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, 'wb') as target:
            encrypt(scoped, target, password)
            target.flush()
            os.fsync(target.fileno())
    except BaseException:
        Path(destination).unlink(missing_ok=True)
        raise
    return inventory


def load_items(archive, expected):
    rows=backup.inspect(archive)
    if not rows:
        raise ValueError('No managed AWG interfaces to reconstruct.')
    if not isinstance(expected,dict) or set(expected)!={row['name'] for row in rows}:
        raise ValueError('Reviewed controller inventory differs from the archive.')
    metadata=json.loads(archive.read(backup.META)); installed=protocols.capabilities()['amneziawg']
    if not metadata.get('prepared_release') or metadata['prepared_release']!=installed['prepared_release']:
        raise RuntimeError('Install the identical saved runtime release before recovery.')
    items=[]
    for row in rows:
        name=row['name']; files={f:archive.read(f'awg/{name}/{f}') for f in backup.FILES}
        record,key,peers,active=backup.validate_record(name,files)
        validate_peer_inventory(record,peers)
        if row['generation']!=installed['prepared_generation']:
            raise RuntimeError('Installed runtime generation does not match the archive.')
        public=awg.command(str(protocols.ROOT/row['generation']/'bin'/'awg'),'pubkey',input=key+'\n')
        actual={'public_key':public,'address':record['address'],'listen_port':record['port'],
                'peers':{k:{'allowed_ips':sorted(ips),'enabled':k in active} for k,(ips,_) in peers.items()}}
        if expected[name]!=actual:
            raise ValueError('Reviewed controller identity or peer state differs for '+name+'.')
        runtime,panel=awg.managed_configs(record,key)
        items.append((row,record,{'config.json':json.dumps(record)+'\n','private.key':key+'\n',
                'panel.conf':backup.peer_config(panel,peers).decode(),
                'runtime.conf':backup.peer_config(runtime,peers,set(active)).decode()}))
    return items


def preflight(expected_host):
    if not expected_host or socket.gethostname()!=expected_host:
        raise RuntimeError('Destination hostname does not match explicit confirmation.')
    if os.geteuid()!=0 or Path('/.dockerenv').exists() or protocols.job_active():
        raise RuntimeError('Use a standard root systemd node with no active runtime maintenance.')
    for unit in (*deployment.NODE_UNITS,*deployment.PANEL_UNITS,*deployment.WORKER_UNITS,deployment.WATCHDOG):
        result=subprocess.run(['systemctl','show',unit,'--property=LoadState,ActiveState'],capture_output=True,text=True,timeout=8)
        fields=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
        if fields.get('LoadState')!='not-found' and (result.returncode or fields.get('ActiveState') not in ('inactive','failed')):
            raise RuntimeError('Stop node and panel writers before reconstruction: '+unit)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path); p.add_argument('--node-id',type=int)
    p.add_argument('--restore',action='store_true');p.add_argument('--confirm-empty-host',action='store_true')
    p.add_argument('--expected-host');p.add_argument('--controller-inventory',type=Path)
    p.add_argument('--export-node',type=Path,help='Export an encrypted AWG-only archive for the selected source node.')
    args=p.parse_args()
    try:
        if args.export_node and (args.restore or args.node_id is None):
            raise ValueError('Use --export-node with --node-id, without --restore.')
        with opened_backup(args.archive) as plain, ZipFile(plain) as archive:
            if args.export_node:
                password=validate_password(getpass.getpass('Node recovery package password: ').encode())
                if getpass.getpass('Confirm password: ').encode()!=password:
                    raise ValueError('Passwords do not match.')
                export_node(archive,args.node_id,args.export_node,password)
                print('Encrypted node-only AWG package created. Keep the password separately.')
                return
            identity,buf,inventory=extract(archive,args.node_id)
        if not args.restore:
            print(json.dumps({'source_node_id':args.node_id,'source_name':identity.get('name') or identity.get('host'),'managed':inventory['managed'],'test_only':inventory['test']},indent=2));return
        if not args.confirm_empty_host or not args.controller_inventory:
            raise RuntimeError('Provide an independently reviewed controller inventory and confirm the empty host.')
        if args.node_id is None and identity.get('host')!=args.expected_host:
            raise RuntimeError('Direct node archive hostname differs from the destination.')
        reviewed=json.loads(args.controller_inventory.read_text())
        if reviewed.get('source_node_id')!=args.node_id or reviewed.get('destination_host')!=args.expected_host:
            raise ValueError('Reviewed controller inventory has a different source or destination identity.')
        preflight(args.expected_host)
        with deployment.deployment_lock(protocols.PANEL_ROOT):
            preflight(args.expected_host)
            with ZipFile(buf) as nested:
                items=load_items(nested,reviewed.get('interfaces'))
            names=reconstruct(items,restore_boot=False)
        print('Restored stopped managed interfaces: '+', '.join(names)+'. Review controller state before enabling traffic.')
    except (OSError,RuntimeError,ValueError,KeyError,TypeError,subprocess.SubprocessError,BadZipFile) as exc:
        p.exit(1,'Node AWG recovery stopped: '+(str(exc) if isinstance(exc,(ValueError,RuntimeError)) else type(exc).__name__)+'\n')


if __name__=='__main__':main()
