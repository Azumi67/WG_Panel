import base64
import binascii
import ipaddress


def public_key(value):
    if not isinstance(value,str) or len(value)!=44:
        raise ValueError('Enter a valid 32-byte client public key.')
    try:
        raw=base64.b64decode(value,validate=True)
    except (ValueError,binascii.Error):
        raise ValueError('Enter a valid 32-byte client public key.') from None
    if len(raw)!=32 or not any(raw) or base64.b64encode(raw).decode()!=value:
        raise ValueError('Enter a valid 32-byte client public key.')
    return value


def parse_allowed(text):
    result={}
    for line in text.splitlines():
        fields=line.split(None,1)
        if len(fields)!=2:
            raise RuntimeError('Unexpected AWG peer output. Inspect the runtime over SSH.')
        key=public_key(fields[0])
        if key in result:
            raise RuntimeError('Duplicate peer in runtime output.')
        value=fields[1].strip()
        result[key]=[] if value=='(none)' else [ipaddress.ip_network(v,strict=True) for v in value.replace(',',' ').split()]
    return result


def allocate(record,existing,keys):
    if not isinstance(keys,list) or not 1<=len(keys)<=20:
        raise ValueError('Enter one to twenty client public keys.')
    keys=[public_key(key) for key in keys]
    if len(set(keys))!=len(keys) or any(key in existing for key in keys):
        raise ValueError('Duplicate or already registered public key.')
    if len(existing)+len(keys)>100:
        raise ValueError('Test mode supports at most 100 peers per interface.')
    iface=ipaddress.IPv4Interface(record['address'])
    occupied=[network for values in existing.values() for network in values if network.version==4]
    free=(str(host)+'/32' for host in iface.network.hosts() if host!=iface.ip and not any(host in network for network in occupied))
    result={}
    for key in keys:
        addr=next(free,None)
        if addr is None:
            raise ValueError('Not enough free client addresses.')
        result[key]=addr
    return result


def operate(record,data):
    from agent import awg_interfaces as interfaces
    name=record['name']
    if interfaces.active(name)!='active' or interfaces.protocols.selection()!=record['generation']:
        raise RuntimeError('Start the matching managed interface first.')
    awg=str(interfaces.protocols.ROOT/record['generation']/'bin'/'awg')
    command=interfaces.command
    server_key=public_key(command(awg,'show',name,'public-key'))
    expected=command(awg,'pubkey',input=(interfaces.directory()/name/'private.key').read_text())
    if server_key!=expected or command(awg,'show',name,'listen-port')!=str(record['port']):
        raise RuntimeError('The live interface does not match its managed record.')
    def read():
        return parse_allowed(command(awg,'show',name,'allowed-ips'))
    before=read()
    action=data['action']
    if action=='peer_add':
        wanted=allocate(record,before,data.get('keys'))
        if server_key in wanted:
            raise ValueError('A client cannot use the server public key.')
        args=[]
        for key,address in wanted.items():
            args.extend(('peer',key,'allowed-ips',address))
        try:
            command(awg,'set',name,*args)
            after=read()
            if any(after.get(key)!=[ipaddress.ip_network(address)] for key,address in wanted.items()) or any(after.get(key)!=value for key,value in before.items()):
                raise RuntimeError('Peer registration could not be verified.')
        except Exception:
            try:
                for key in wanted:
                    if key in read():
                        command(awg,'set',name,'peer',key,'remove')
                if read()!=before:
                    raise RuntimeError('Peer state changed.')
            except Exception:
                raise RuntimeError('Registration failed and runtime state needs review. Refresh and inspect over SSH.') from None
            raise RuntimeError('Registration failed; newly registered peers were rolled back.') from None
    elif action=='peer_remove':
        key=public_key(data.get('key'))
        if key not in before:
            raise ValueError('Peer no longer exists. Refresh the list.')
        command(awg,'set',name,'peer',key,'remove')
        after=read()
        if key in after:
            raise RuntimeError('Peer removal could not be verified. Refresh before retrying.')
    elif action=='peer_list':
        after=before
    else:
        raise ValueError('Unsupported peer operation.')
    return {'server_public_key':server_key,'server_address':str(ipaddress.ip_interface(record['address']).ip),'port':record['port'],'peers':[{'public_key':key,'allowed_ips':[str(network) for network in values]} for key,values in after.items()]}
