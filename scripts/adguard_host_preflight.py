#!/usr/bin/env python3
"""Host setup discovery and non-activating diagnostics for the managed resolver."""
import concurrent.futures
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import struct
import secrets
import sys


from fetch_adguard_release import ARCH

PACKAGES = {'nft':'nftables','ip':'iproute2','ss':'iproute2','flock':'util-linux',
            'useradd':'passwd','htpasswd':'apache2-utils','realpath':'coreutils','systemctl':'systemd'}


def platform_info():
    info = {}
    try:
        for line in Path('/etc/os-release').read_text().splitlines():
            key, sep, val = line.partition('=')
            if sep and key in ('ID','VERSION_ID','PRETTY_NAME'):
                info[key] = val.strip().strip('"\'')
    except OSError:
        pass
    return {'os':info.get('ID','unknown'), 'os_version':info.get('VERSION_ID','unknown'),
            'distribution':info.get('PRETTY_NAME','Unknown Linux'),
            'kernel':platform.release(),'architecture':platform.machine(),
            'release_arch':ARCH.get(platform.machine().lower()),
            'supported':platform.system()=='Linux' and info.get('ID') in ('debian','ubuntu')
                        and platform.machine().lower() in ARCH and sys.version_info >= (3,9)}


def missing_packages():
    return sorted({package for tool,package in PACKAGES.items() if not shutil.which(tool)})


def upstream_probe(address, tcp=False):
    
    ident=secrets.randbelow(65536)
    q=struct.pack('!6H',ident,0x100,1,0,0,0)+b'\x07example\x03com\x00'+struct.pack('!HH',1,1)
    family=socket.AF_INET6 if ':' in address else socket.AF_INET
    try:
        with socket.socket(family,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.5)
            sock.connect((address,53))
            if tcp:
                sock.sendall(struct.pack('!H',len(q))+q)
                with sock.makefile('rb') as f:
                    n=f.read(2)
                    if len(n)!=2: return False
                    raw=f.read(struct.unpack('!H',n)[0])
            else:
                sock.send(q);raw=sock.recv(4096)
            if len(raw)<12: return False
            rid,flags,qd,an,_,_=struct.unpack_from('!6H',raw)
            return rid==ident and bool(flags&0x8000) and not flags&0x0200 and not flags&15 and qd==1 and an>0
    except (OSError,ValueError,struct.error):
        return False


def report(cp, network=False):
    base,ag=cp.base,cp.adguard
    checks=[]
    def add(name, status, detail):
        checks.append({'check':name,'status':status,'detail':detail})
    def attempt(name, fn):
        try:
            value=fn();add(name,'pass',value);return True,value
        except Exception as e:
            add(name,'blocked',str(e)[:500]);return False,None
    info=platform_info()
    add('platform','pass' if info['supported'] else 'blocked',info)
    missing=missing_packages()
    add('host commands','blocked' if missing else 'pass',missing or 'Required commands available')
    def systemd():
        if not Path('/run/systemd/system').is_dir(): raise RuntimeError('Running host systemd required')
        result=base.run(['systemctl','--version']).stdout
        m=re.search(r'^systemd\s+(\d+)',result)
        if not m or int(m.group(1))<247: raise RuntimeError('systemd 247 or newer required')
        if shutil.which('systemd-detect-virt') and base.run(['systemd-detect-virt','--container'],check=False).returncode==0:
            raise RuntimeError('Container hosts are not supported by this installer')
        return result.splitlines()[0]
    attempt('systemd',systemd)
    attempt('AdGuard executable',lambda:ag.check_binary(base))
    def watchdog():
        if base.run(['systemctl','is-active','--quiet',base.TIMER],check=False).returncode: raise RuntimeError('Rollback watchdog is not active')
        if base.run(['systemctl','is-enabled','--quiet',base.TIMER],check=False).returncode: raise RuntimeError('Rollback watchdog is not enabled')
        return 'Active and enabled'
    attempt('rollback watchdog',watchdog)
    def units():
        for unit in (*[cp.service(port) for port in cp.PORTS],base.TIMER,'wgpanel-content-watchdog.service'):
            result=base.run(['systemctl','show','-p','LoadState','-p','LoadError','-p','FragmentPath',unit],check=False)
            props=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
            if result.returncode or props.get('LoadState')!='loaded':
                detail=props.get('LoadError') or getattr(result,'stderr','').strip() or 'No load error detail reported'
                raise RuntimeError(f'{unit}: LoadState={props.get("LoadState","unknown")}; {detail}; FragmentPath={props.get("FragmentPath", "unknown")}. Run systemctl status {unit} --no-pager and journalctl -b -p warning --no-pager')
        return 'All four resolver instances and watchdog units loaded'
    attempt('service units',units)
    attempt('resolver account isolation',ag.account_dirs)
    try:
        fw=base.firewall_report();add('NAT compatibility','pass' if fw['compatible'] else 'blocked',fw)
    except Exception as e: add('NAT compatibility','blocked',str(e)[:500])
    try:
        raw=json.loads(base.run(['nft','-j','list','ruleset']).stdout)['nftables']
        hooks=[c['chain'] for c in raw if 'chain' in c and c['chain'].get('hook')=='input' and c['chain'].get('type')=='filter' and c['chain'].get('table')!=base.TABLE]
        if hooks:
            add('existing INPUT firewall','warning',{'chains':[' '.join(str(c.get(k,'')) for k in ('family','table','name')) for c in hooks], 'note':'Existing INPUT rules may reject redirected DNS; verify from a tunnel client. No automatic changes.'})
        else: add('existing INPUT firewall','pass','No foreign nftables input filter hooks detected (not a connectivity guarantee)')
    except Exception as e: add('existing INPUT firewall','warning',str(e)[:500])
    def inventory():
        devices=base.inventory()
        if not devices: raise RuntimeError('No running WG/AWG tunnel with a usable address; bring up an interface first')
        return devices
    ok,devices=attempt('tunnel inventory',inventory)
    def state_check():
        s=cp.load()
        if base.nft_table() and not (s['active'] or s['pending']): raise RuntimeError('Unexpected panel-owned protection table; review before enabling')
        if s['pending']: add('pending deployment','warning','Resolve pending deployment before upgrading')
        return s
    try:
        state=state_check();state_ok=True
        add('protection state','pass',{'active_profiles':len(state['active']), 'pending':bool(state['pending'])})
    except Exception as e:
        state_ok=False;state=None;add('protection state','blocked',str(e)[:500])
    if state_ok:
        owned={p['port'] for p in state['active']}
        def ports():
            busy=[];available=[]
            for port in cp.PORTS:
                if port in owned: continue
                if cp.service_active(port) or base.run(['ss','-H','-lntu','sport = :'+str(port)]).stdout.strip() or base.run(['ss','-H','-lnt','sport = :'+str(port+ag.WEB_OFFSET)]).stdout.strip(): busy.append(port)
                else: available.append(port)
            
            if not owned and cp.PORTS[0] in busy: raise RuntimeError(f'Resolver {cp.PORTS[0]} or its private management port is occupied; inspect ss -lntup')
            if busy: add('additional resolver slots','warning',{'occupied':busy,'free':available})
            return {'free':available,'assigned':sorted(owned),'occupied':busy}
        attempt('resolver ports',ports)
        if state['active']:
            attempt('active firewall integrity',lambda: 'Confirmed rules match' if cp.matches_firewall(state) else (_ for _ in ()).throw(RuntimeError('Active protection rules differ from confirmed policy')))
            for p in state['active']:
                attempt('resolver '+str(p['port']),lambda p=p: (cp.health(p,full=False) or 'DNS and local block probe passed'))
    
    
    if ok and state_ok and not state['active'] and not state['pending'] and not any(x['status']=='blocked' for x in checks):
        def candidate():
            p=cp.normalize({'profiles':[{'name':'Setup check','preset':'security','interfaces':[devices[0]['name']],'restrict_dot':True,'restrict_doh':True}]},devices)
            cp.validate(p,[])
            return 'AdGuard configuration and enhanced DNS nftables check-only transaction passed for '+devices[0]['name']
        attempt('candidate configuration',candidate)
    if network:
        targets={a for preset in ('security','family') for a in base.PRESETS[preset]}
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            tasks={(a,t):pool.submit(upstream_probe,a,t) for a in sorted(targets) for t in (False,True)}
            results={k:v.result() for k,v in tasks.items()}
        for preset in ('security','family'):
            addresses=base.PRESETS[preset]
            results_by_family={f'ipv{v}_{proto}':any(results[(a,t)] for a in addresses if (':' in a)==(v==6)) for v in (4,6) for proto,t in (('udp',False),('tcp',True))}
            udp=results_by_family['ipv4_udp'] or results_by_family['ipv6_udp']
            tcp=results_by_family['ipv4_tcp'] or results_by_family['ipv6_tcp']
            add(preset+' upstream DNS','pass' if udp and tcp else 'warning' if udp or tcp else 'blocked',dict(results_by_family,note='Direct upstream reachability only. IPv6 upstream is optional on IPv4 hosts. Stage tests verify actual filtering.'))
    else:
        add('upstream network','skipped','Use preflight --network for direct upstream DNS tests')
    return {'ready':not any(c['status']=='blocked' for c in checks),'checks':checks,'note':'No firewall policy activated. Staged deployment and client verification are still required.'}


if __name__=='__main__':
    if sys.argv[1:]==['platform']:
        data=platform_info();print(json.dumps(data,indent=2));sys.exit(not data['supported'])
    if sys.argv[1:]==['missing-packages']:
        print(' '.join(missing_packages()));sys.exit(0)
    sys.exit('Use platform or missing-packages; installed engine provides preflight.')
