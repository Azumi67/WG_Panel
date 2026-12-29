#!/usr/bin/env python3
"""Reviewed SSH-only migration of stock native service definitions.

Never migrates the database, replaces a custom service, or disables a VPN.
This tool only migrates service definitions; use the signed upgrade and recovery tools for releases.
"""
import argparse
import json
import os
import hashlib
import re
import shlex
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts import deployment
from scripts.root_service_policy import (directives, expected_command, read_unit, safe_path,
                                         service_info, verify_effective, verify_venv, write_unit)
from scripts.permission_policy import trusted_root

SYSTEM = Path('/etc/systemd/system')
DROP_NAME = '90-wgpanel-root-policy.conf'
PANEL_ROLES = {'wg-panel.service':'panel','wg-panel-bot.service':'bot',
               'wg-monitor.service':'monitor','wg-provision.service':'provision',
               'wg-reseller-worker.service':'workspace','wg-plan-shop.service':'shop',
               'wg-reseller-watchdog.service':'watchdog'}
NODE_ROLES = {'wg-node-agent.service':'node'}


def _inspect_bot_override(path, *, allow_repair=False):
    text, mode = read_unit(path)
    if mode & 0o077 and not allow_repair:
        raise RuntimeError('Bot override may contain credentials; secure its permissions and review it first.')
    section = ''
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(('#',';')): continue
        if line=='[Service]': section='Service'; continue
        if section!='Service' or not line.startswith('Environment=') or line.endswith('\\'):
            raise RuntimeError('Custom bot service override requires review.')
        
        
        try: assignments=shlex.split(line.split('=',1)[1])
        except ValueError: assignments=[]
        if not assignments or any('=' not in v or v.split('=',1)[0] not in
                ('PANEL_BASE_URL','PANEL_INTERNAL_BASE_URL','PANEL_API_KEY','NO_PROXY','no_proxy') for v in assignments):
            raise RuntimeError('Custom bot environment override requires review.')
    return {'path':str(path),'sha256':hashlib.sha256(text.encode()).hexdigest(),'mode':mode}


LEGACY_HOST_DROP = '91-wgpanel-host-security.conf'


STANDARD_EXEC_PATHS = frozenset(('/usr/local/sbin','/usr/local/bin','/usr/sbin','/usr/bin','/sbin','/bin'))
SAFE_UNSET = frozenset(('PYTHONPATH','PYTHONHOME','PYTHONSTARTUP','PYTHONUSERBASE','PYTHONINSPECT',
                        'LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT','BASH_ENV','ENV','GCONV_PATH'))


def standard_path(value, *, require_general_tools=True):
    paths=value.split(':')
    if not paths or not set(paths)<=STANDARD_EXEC_PATHS:
        return False
    if require_general_tools and (not set(paths)&{'/usr/bin','/bin'} or not set(paths)&{'/usr/sbin','/sbin'}):
        return False
    try:
        for path in paths:
            real=Path(path).resolve(strict=True)
            if str(real) not in STANDARD_EXEC_PATHS:
                return False
            with trusted_root(real): pass
    except (OSError,ValueError,RuntimeError):
        return False
    return True


def legacy_environment(value):
    try: assignments=shlex.split(value)
    except ValueError: return False
    return bool(assignments) and all(v in ('PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','PYTHONUNBUFFERED=1')
        or (v.startswith('PATH=') and standard_path(v[5:])) for v in assignments)


def private_bot_runtime(root):
    return 'wgpanel-tg-restore-'+hashlib.sha256(os.fsencode(Path(root)/'instance')).hexdigest()[:24]




HOST_SECURITY_KEYS = frozenset(['PrivateTmp', 'PrivateDevices', 'PrivateNetwork', 'PrivateUsers', 'PrivateMounts', 'ProtectSystem', 'ProtectHome', 'ProtectKernelTunables', 'ProtectKernelModules', 'ProtectKernelLogs', 'ProtectControlGroups', 'ProtectClock', 'ProtectHostname', 'ProtectProc', 'ProcSubset', 'NoNewPrivileges', 'RestrictSUIDSGID', 'LockPersonality', 'RestrictRealtime', 'RestrictNamespaces', 'MemoryDenyWriteExecute', 'SystemCallFilter', 'SystemCallArchitectures', 'SystemCallErrorNumber', 'CapabilityBoundingSet', 'AmbientCapabilities', 'RestrictAddressFamilies', 'ReadOnlyPaths', 'ReadWritePaths', 'InaccessiblePaths', 'UMask', 'LimitCORE', 'CPUAccounting', 'MemoryAccounting', 'TasksAccounting', 'IOAccounting', 'IPAddressAllow', 'IPAddressDeny', 'DevicePolicy', 'DeviceAllow'])


def inspect_legacy_host_override(path, role, root):
    text,mode=read_unit(path)
    expected={line.split('=',1)[0]:line.split('=',1)[1] for line in directives(role,root).splitlines() if '=' in line}
    section=''
    
    
    bot_paths=[]
    bot_other_paths=False
    bot_runtime={}
    for raw in text.splitlines():
        line=raw.strip()
        if not line or line.startswith(('#',';')): continue
        if line in ('[Unit]','[Service]'):
            section=line[1:-1];continue
        key,sep,value=line.partition('=')
        if not sep or '\\' in line or '%' in line or not re.fullmatch(r'[A-Za-z][A-Za-z0-9]*',key):
            raise RuntimeError('Unsupported legacy host-security syntax: '+path.parent.name)
        if section=='Unit' and key in ('Wants','After'):
            if set(value.split()) <= {'wgpanel-network-counters.socket','network-online.target','network.target','wg-panel.service','postgresql.service'} and value:
                continue
        if section=='Unit' and role=='bot' and key in ('StartLimitIntervalSec','StartLimitBurst'):
            if re.fullmatch(r'[0-9]+(?:s|min|h)?' if key=='StartLimitIntervalSec' else r'[0-9]+',value): continue
        if section!='Service':
            raise RuntimeError('Unsupported legacy host-security directive: '+path.parent.name+' '+key)
        if key in ('User','Group','DynamicUser'):
            if value!=expected.get(key):
                raise RuntimeError('Legacy host-security identity conflicts: '+path.parent.name+' '+key)
            continue
        if key=='Environment':
            if legacy_environment(value): continue
            raise RuntimeError('Legacy host-security environment requires review: '+path.parent.name)
        if key=='UnsetEnvironment':
            if value and set(value.split())<=SAFE_UNSET: continue
            raise RuntimeError('Legacy host-security environment reset requires review: '+path.parent.name)
        if role=='bot':
            if key=='Restart' and value in ('on-failure','always'): continue
            if key=='RestartSec' and re.fullmatch(r'[0-9]+(?:s|min)?',value): continue
            if key=='ReadWritePaths':
                if value in ('',str(Path(root)/'instance/admin-bot-state')):
                    bot_paths.append(value); continue
                bot_other_paths=True
            if key in ('RuntimeDirectory','RuntimeDirectoryMode','RuntimeDirectoryPreserve'):
                if key in bot_runtime: raise RuntimeError('Repeated legacy bot runtime directive: '+key)
                bot_runtime[key]=value
                continue
        if key not in HOST_SECURITY_KEYS:
            raise RuntimeError('Unsupported legacy host-security directive: '+path.parent.name+' '+key)
        if role in ('bot','watchdog') and key=='DeviceAllow':
            raise RuntimeError('Legacy host-security device access requires review: '+path.parent.name)
        if key in expected:
            if expected[key] in ('yes','no') and value.lower() in ('true','false','1','0','on','off','yes','no'):
                value='yes' if value.lower() in ('true','1','on','yes') else 'no'
            if key=='UMask' and re.fullmatch(r'[0-7]{1,4}',value): value=format(int(value,8),'04o')
            if key=='ProtectSystem' and expected[key]=='full' and value in ('full','strict'): continue
            if key=='ProtectHome' and expected[key]=='read-only' and value in ('yes','true','tmpfs'): continue
            if key in ('ReadOnlyPaths','InaccessiblePaths') and value: continue
            if key=='ReadWritePaths' and value and set(value.split())<=set(expected[key].split())|{str(root/'instance')}: continue
            if key=='RestrictAddressFamilies' and value and set(value.split())<=set(expected[key].split()): continue
            if value!=expected[key]:
                raise RuntimeError('Legacy host-security directive conflicts with target: '+path.parent.name+' '+key)
        
        
        if not value and key not in ('CapabilityBoundingSet','AmbientCapabilities'):
            raise RuntimeError('Legacy host-security reset requires review: '+path.parent.name+' '+key)
    result={'path':str(path),'sha256':hashlib.sha256(text.encode()).hexdigest(),'mode':mode}
    if bot_paths or bot_runtime:
        if (role!='bot' or bot_other_paths or bot_paths!=['',str(Path(root)/'instance/admin-bot-state')]
                or bot_runtime.get('RuntimeDirectory')!=private_bot_runtime(root)
                or bot_runtime.get('RuntimeDirectoryMode')!='0700'
                or bot_runtime.get('RuntimeDirectoryPreserve','no') not in ('yes','no','true','false','restart')):
            raise RuntimeError('Legacy bot private-state or restore-spool configuration requires review: '+path.parent.name)
        result['private_bot_state']=True
    return result


def build_plan(root, scope, *, allow_combined=False, allow_legacy_host=False):
    root = safe_path(root)
    runtime = root/'agent' if scope=='node' else root
    verify_venv(runtime/'venv')
    roles = NODE_ROLES if scope=='node' else PANEL_ROLES
    services = deployment.discover_services(root, scope)
    if any(name not in roles and name!=deployment.WATCHDOG for name in services):
        raise RuntimeError('Legacy or custom service names require reviewed manual maintenance.')
    entries = []
    for name, role in roles.items():
        info = service_info(name)
        if info.get('LoadState')=='not-found': continue
        expected = expected_command(role,runtime)
        command_ok = 'argv[]='+expected+' ;' in info.get('ExecStart','')
        combined = False
        if allow_combined and scope=='panel' and role=='workspace' and not command_ok:
            python = str(runtime/'venv/bin/python')
            bases = (python+' -m reseller_portal.worker', python+' '+str(runtime/'reseller_portal/worker.py'))
            combined = any('argv[]='+base+suffix+' ;' in info.get('ExecStart','')
                           for base in bases for suffix in ('',' --role combined'))
            command_ok = combined
        if (info.get('LoadState')!='loaded' or info.get('FragmentPath')!=str(SYSTEM/name)
                or info.get('User','') not in ('','root','0') or info.get('Group','') not in ('','root','0')
                or info.get('DynamicUser')!='no' or info.get('WorkingDirectory')!=str(runtime)
                or not command_ok):
            raise RuntimeError('Custom or non-root service requires review: '+name)
        fragment, _ = read_unit(SYSTEM/name)
        
        allowed = {'Unit':{'Description','After','Wants','Requires'},
                   'Service':{'Type','User','Group','WorkingDirectory','EnvironmentFile','ExecStart',
                              'Restart','RestartSec','TimeoutStartSec','TimeoutStopSec','KillMode','LimitNOFILE',
                              'UMask','CPUAccounting','MemoryAccounting','TasksAccounting','IOAccounting','NoNewPrivileges'},
                   'Install':{'WantedBy'}}
        generated = set(directives(role,runtime).splitlines())
        section = ''
        for line in fragment.splitlines():
            line = line.strip()
            if not line or line.startswith(('#',';')): continue
            if line in ('[Unit]','[Service]','[Install]'):
                section=line[1:-1];continue
            key, sep, value = line.partition('=')
            if (not sep or line.endswith('\\') or
                (key not in allowed.get(section,set()) and not (section=='Service' and (line in generated or line=='Environment=PYTHONUNBUFFERED=1')))):
                raise RuntimeError('Custom service definition requires review: '+name)
            if key=='EnvironmentFile' and value!=str(runtime/'.env'):
                raise RuntimeError('Custom service environment file requires review: '+name)
        drop = SYSTEM/(name+'.d')/DROP_NAME
        allowed = {str(drop)}
        legacy_host=None
        bot_override=None
        legacy_path=drop.parent/LEGACY_HOST_DROP
        if allow_legacy_host and scope=='panel' and str(legacy_path) in info.get('DropInPaths','').split():
            legacy_host=inspect_legacy_host_override(legacy_path,role,runtime)
            allowed.add(str(legacy_path))
        if role=='bot':
            override = drop.parent/'override.conf'
            allowed.add(str(override))
            if str(override) in info.get('DropInPaths','').split():
                bot_override=_inspect_bot_override(override,allow_repair=bool(legacy_host))
        if set(info.get('DropInPaths','').split())-allowed:
            raise RuntimeError('Unknown service override requires review: '+name)
        guard = 'ExecStartPre=/usr/bin/python3 -I -S '+str(root/'scripts/root_service_policy.py')+' check-venv '+str(runtime/'venv')
        profile = '# WGPanel root service policy revision 2\n[Service]\n'+directives(role,runtime,preflight=guard not in fragment.splitlines())+'\n'
        if legacy_host and legacy_host.get('private_bot_state'):
            profile += 'Environment=WG_ADMIN_BOT_PRIVATE_STATE=1\n'
        if combined:
            
            profile += 'ExecStart=\nExecStart='+expected+'\n'
        previous = None
        if drop.exists() or drop.is_symlink():
            previous, _ = read_unit(drop)
            if previous!=profile: raise RuntimeError('Existing migration override differs; review: '+name)
        entries.append({'unit':name,'role':role,'path':drop,'profile':profile,'previous':previous,'combined':combined,'legacy_host':legacy_host,'bot_override':bot_override})
    if not entries: raise RuntimeError('No supported installed services.')
    return services,entries


def _journal(root,scope,status,services,entries):
    state = root/'instance'/'root-service-migration.json'
    payload = {'revision':2,'scope':scope,'status':status,'at':int(time.time()),'active_before':services,
               'units':[{'name':e['unit'],'dropin_preexisted':e['previous'] is not None} for e in entries]}
    write_unit(state,json.dumps(payload,indent=2)+'\n',mode=0o600)


def apply(root,scope):
    with deployment.deployment_lock(root):
        if scope == "panel":
            from scripts.major_upgrade import require_idle
            require_idle(root)
        journal = root/'instance'/'root-service-migration.json'
        if journal.exists() or journal.is_symlink():
            text,_ = read_unit(journal)
            if json.loads(text).get('status') in ('applying','recovery-required'):
                raise RuntimeError('An interrupted service migration requires offline recovery; review its private journal.')
        services, entries = build_plan(root,scope)
        runtime = root/'agent' if scope=='node' else root
        readiness = deployment.readiness_config(root,scope)
        if not deployment.readiness_ok(readiness): raise RuntimeError('Current readiness check failed; repair existing service first.')
        _journal(root,scope,'applying',services,entries)
        installed = []
        try:
            deployment.stop_services(services)
            if scope=='panel' and any(e['role']=='watchdog' for e in entries):
                deployment.systemctl('stop','wg-reseller-watchdog.service')
            for entry in entries:
                path = entry['path']
                if entry['previous'] is None:
                    path.parent.mkdir(mode=0o755,exist_ok=True)
                    with trusted_root(path.parent): pass
                    
                    installed.append(entry)
                    write_unit(path,entry['profile'])
            deployment.systemctl('daemon-reload')
            for entry in entries: verify_effective(entry['unit'],entry['role'],runtime)
            deployment.start_services(root,services,readiness=readiness)
            _journal(root,scope,'verified',services,entries)
        except Exception:
            try:
                deployment.stop_services(services)
                for entry in reversed(installed):
                    path = entry['path']
                    if path.exists() or path.is_symlink():
                        content,_ = read_unit(path)
                        if content!=entry['profile']: raise RuntimeError('Migration override unexpectedly changed.')
                        path.unlink()
                deployment.systemctl('daemon-reload')
                deployment.start_services(root,services,readiness=readiness)
                _journal(root,scope,'rolled-back',services,entries)
            except Exception:
                _journal(root,scope,'recovery-required',services,entries)
                raise RuntimeError('Service migration recovery failed; inspect the private journal and systemd over SSH.') from None
            raise RuntimeError('Service policy migration failed; prior active services recovered.') from None
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','apply'))
    parser.add_argument('--scope',choices=('panel','node'),default='panel')
    parser.add_argument('--root',type=Path,default=ROOT)
    parser.add_argument('--confirm',action='store_true',help='Confirm a maintenance window and verified recovery copy.')
    args = parser.parse_args()
    if os.geteuid()!=0: parser.error('Run reviewed native maintenance as root.')
    if args.action=='apply' and not args.confirm: parser.error('Review plan first; then supply --confirm.')
    root=safe_path(args.root)
    try:
        if args.action=='plan':
            services, entries=build_plan(root,args.scope)
            print(json.dumps({'active_services':services,'managed_units':[e['unit'] for e in entries],
                              'revision':2,'changes':'WGPanel-owned systemd drop-ins only'},indent=2))
        else: print('Verified service profiles:',apply(root,args.scope))
    except (OSError,ValueError,RuntimeError) as exc: parser.exit(1,str(exc)+'\n')

if __name__=='__main__': main()
