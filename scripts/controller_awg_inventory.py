"""Export an independent, read-only recovery inventory from a stopped controller database.

No node requests or database writes. Review account permissions, expiry, and quota state
before activating restored interfaces. The inventory is not an automatic restore.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
from panel_core.remote_awg import validate_catalog_row, valid_key


def build_inventory(node_id, destination_host, interfaces, peers):
    if type(node_id) is not int or node_id <= 0 or not destination_host or len(destination_host)>253 or any(c.isspace() for c in destination_host):
        raise ValueError('Explicit node ID and destination hostname required.')
    result = {'source_node_id':node_id,'destination_host':destination_host,'interfaces':{}}
    for row in interfaces:
        meta = validate_catalog_row(json.loads(row['remote_awg']))
        name = meta['name']
        if row['name'] != f'n{node_id}:{name}' or row['public_key'] != meta['public_key'] or row['address'] != meta['address'] or row['listen_port'] != meta['listen_port'] or name in result['interfaces']:
            raise ValueError('Controller mirror identity mismatch.')
        result['interfaces'][name]={'public_key':meta['public_key'],'address':meta['address'],'listen_port':meta['listen_port'],'peers':{}}
    if not result['interfaces']:
        raise ValueError('No managed AWG mirrors for the selected node.')
    used = {name:set() for name in result['interfaces']}
    for row in peers:
        name = row['interface_name'].split(':',1)[-1]
        if name not in result['interfaces'] or row['interface_name'] != f'n{node_id}:{name}':
            raise ValueError('Unexpected peer scope.')
        target=result['interfaces'][name]; public=row['public_key']; status=row['status']
        host = ipaddress.ip_interface(row['address']).ip
        server = ipaddress.ip_interface(target['address'])
        if not valid_key(public) or public in target['peers'] or status not in ('online','offline','blocked') or host.version!=4 or host not in server.network or host in {server.ip,server.network.network_address,server.network.broadcast_address} or host in used[name]:
            raise ValueError('Invalid or ambiguous controller peer record.')
        used[name].add(host)
        target['peers'][public]={'allowed_ips':[f'{host}/32'],'enabled':status=='online'}
    return result


def export_inventory(engine, node_id, destination_host):
    from sqlalchemy import text
    with engine.connect() as conn:
        if engine.dialect.name=='postgresql':
            conn=conn.execution_options(isolation_level='REPEATABLE READ')
            conn.execute(text('SET TRANSACTION READ ONLY'))
        elif engine.dialect.name=='sqlite':
            conn.exec_driver_sql('PRAGMA query_only=ON')
            conn.exec_driver_sql('BEGIN')
        else:
            raise ValueError('Unsupported controller database.')
        if not conn.execute(text('SELECT id FROM node WHERE id=:id'),{'id':node_id}).first():
            raise ValueError('Controller node does not exist.')
        interfaces=conn.execute(text('SELECT name,public_key,address,listen_port,remote_awg FROM interface_config WHERE node_id=:id AND remote_awg IS NOT NULL'),{'id':node_id}).mappings().all()
        peers=conn.execute(text('SELECT i.name AS interface_name,p.public_key,p.address,p.status FROM peer p JOIN interface_config i ON i.id=p.iface_id WHERE i.node_id=:id AND i.remote_awg IS NOT NULL'),{'id':node_id}).mappings().all()
        return build_inventory(node_id,destination_host,interfaces,peers)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node-id',required=True,type=int)
    parser.add_argument('--expected-host',required=True)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--confirm-writers-stopped',action='store_true')
    args=parser.parse_args()
    if not args.confirm_writers_stopped:
        parser.error('Stop panel and node writers and confirm the reviewed recovery database.')
    try:
        from dotenv import load_dotenv
        from sqlalchemy import create_engine
        load_dotenv(Path(__file__).resolve().parents[1]/'.env',override=False)
        from config import Config
        engine=create_engine(Config.SQLALCHEMY_DATABASE_URI,hide_parameters=True)
        try:
            inventory=export_inventory(engine,args.node_id,args.expected_host)
        finally:
            engine.dispose()
        fd=os.open(args.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as f:
            json.dump(inventory,f,indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
        print('Recovery inventory written. Review subscription, reseller and quota state before any activation.')
    except Exception as exc:
        # Database errors can include credentials or customer data; do not print them.
        parser.exit(1,'Inventory export failed: '+type(exc).__name__+'; review the database and destination.\n')

if __name__=='__main__': main()
