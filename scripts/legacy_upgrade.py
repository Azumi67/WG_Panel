"""Conservative retirement of a reported 4.0.0 security-repair variant.

The hashes identify the exact 37 local artifacts reported by the operator;
this is NOT an official upstream release inventory or proof of provenance.
Recognition is not authorization to rewrite services or execute old code.
All ordinary preflight, recovery, signature and database checks still apply.
"""
from __future__ import annotations

import argparse
import ast
import fcntl
from contextlib import contextmanager
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import deployment as d, security_state

LEGACY_HASHES = {'docker/secret_file.py': 'f337d7e0c223d15004deb5eb37b4225e8fc92d61942da46ddfede190079edff6', 'docs/SECURITY-REPAIR.md': '0dd7a0ee1ca078d2963e42487046c147ae6d6ca9f661a77decfb0b8040dc79a5', 'panel_core/network_counters_client.py': 'be0415636f14c4b54cb9b136cd0cf0989ec429cbe6a69f2d523f096eaff2ffa0', 'panel_core/observer_access.py': '4e3a7b307db3deb4b19ae7d87c7a9f99f370c2845989f0ffc5cca2bd59990d69', 'panel_core/request_limits.py': '543d6b79ee7138687a4333aa844b3234f28fba0d2496c67d2dac67e79da99201', 'panel_core/service_manager.py': '7a36ed54cf6de2199598e3a7198f52dfdb6f926aa9d9291276b746da468f077d', 'panel_core/telegram_lifecycle.py': '89878e9487c6369d7942f041d6ce030172b71f63f1c776c2987caaa8b611e6b4', 'repair-security.sh': '02e8a1fa9fef75aa40e250906038f1c85717e6a57a93cad9a5ccae5850c6e924', 'scripts/install_observer.py': '4395b4f97b34d2822ee268bc03f1104afe764770f4a85dc57ba7cb955d9e2057', 'scripts/network_broker.py': 'b5ea10b8ab69f5a49f46ec912f2c8b8319fdeeb0e9dc4c3db256b9684ec60b51', 'scripts/network_broker_units.py': '89e3c8e9f7e521ee04d6a3a854096d871a6ed669b72b308e2e17e0ede906cacb', 'scripts/security_baseline.json': 'eb48022adc3618e17835a92a907f7ef670df8b9a26dd2ea23701c6988d740181', 'scripts/security_db_snapshot.py': 'ce75746b16a09fdc4a37e43f12c0f5cf315751e12b596d2fb4a4f3499103656c', 'scripts/security_launch.py': '733cd14b56a14915e6f4286bd23fdcb0a5a03d51633dbf0b97f973d8401da691', 'scripts/security_progress.py': '9f5856bd0d99738c7494fd72b168574c8225a0a94cdc640a738f0343915f11bd', 'scripts/security_reconcile.py': '9e35197aa5001d2184da4074793fcb3bc8d46c8c7f2530e80fe4feceb43b3591', 'scripts/security_repair.py': '08bd9c9f8798a7499941cf613c23f8a9ef5bacdd10205fc5940e66df71711f55', 'scripts/security_runtime.py': '50fc566dbcd762a1c7410fc16a7c7b2cecfbecd40d140f07384bef40cedc7186', 'scripts/security_service_start.py': '0cf0fa242e2bf77702576b62ad1c6f7006e9f1079925b4dd1da6ed74a01aca97', 'scripts/service_inventory.py': '7a97faf8171825b17aa2dfaa451303b5172a9c86dd403e9950e9af4e172f17b9', 'scripts/test_broker_activation.py': 'd204dc5cc5d6c945458a1c1f1eb6de8e8bd4ab3ac5f6634402b396552168ab10', 'scripts/test_broker_compatibility.py': '290aa6d3a3ed70a3e5820b6c73bce8c6a8851610a286f95817efb8d4fef4336e', 'scripts/test_host_security.py': '90372d3f25b867aa4f594939da29ef52db94756ddfa0cecbf732ae0e3a0a22ad', 'scripts/test_network_broker.py': '4633b4160160656593b8089e2ec3df1cc5b9437b3d269e5e450925bb130fbc43', 'scripts/test_peer_broker.py': 'f5f05cf4f21d54878ea9ae28f468820de3f8ac6e273d7f99c2ac647763514942', 'scripts/test_security_candidate.py': 'eacbada902db249f6daa04bd5c2a8771ea8dffd62989c2720a30730cbf25cd48', 'scripts/test_security_inspection.py': 'e605654e421c47a3f82f8caa5daf6c290191c3161c917115fb16563cdbdf4937', 'scripts/test_security_progress.py': 'c1c5fec383cd4f3be40812e6e82dbd10f9a390985a3dfd4ca0e683cc9ec16c61', 'scripts/test_security_readiness.py': '7c53eb9525134397c4b317477bbb519fa5947bf01d60019ce91278abc90e6920', 'scripts/test_service_isolation.py': 'ff9da6bfc075cab0733bc366574f5ad4807fca857a817fa4b4d15f41009be0c2', 'scripts/test_service_lifecycle.py': '0d5665f7e13e765003f969ca636d65bbdb35754ca4c6c22c7b02808ca092be79', 'scripts/watchdog_reader.py': '6f98ddee2aa645c1db59044a34d80538c255fd340fb0a40c4902eb6e1a498b05', 'services/observer_bot.py': '5464cd7b8a3b478b1275a18cc08d464d58b57a0048c511c68473b9f7f7a2a8b1', 'static/css/service-manager.css': '7e2abbf944188930689c1b3660546e457befbbfe08f5910a7d88cea1b3f1f6c4', 'static/js/service-manager.js': '0cdfcee504ce57f33dd0d56b333477da6983ff0348efb76b243f2402ec5f38ac', 'systemd/wgpanel-observer.service': '0066576e1324ff9098bd3fc2d316f6a4e0ecc06dc7cdd570ddd7f79c107662ba', 'templates/service_manager.html': '8afeef0e8e95dafb8d09bf42283b3dcdcca576ce571faf740c5e48d56c8be57b'}
MAX_FILE = 16 * 1024 * 1024



AUXILIARY = re.compile(r'^wg[-_]?panel[-_](?:network[-_](?:counters|broker)|observer|security(?:[-_][a-z0-9_-]+)?|content[-_][a-z0-9_-]+|doh[-_][a-z0-9_-]+)\.(?:service|socket|timer|path)$', re.I)
ADGUARD_SETUP = 'wgpanel-adguard-setup.service'
RESOLVER = re.compile(r'^wgpanel-content-resolver@(105[3-6])\.service$')
RESOLVER_TEMPLATE = 'wgpanel-content-resolver@.service'
RESOLVER_BINARY = Path('/usr/local/lib/wgpanel-content-protection/AdGuardHome')

def managed_auxiliary(name):
    return bool(AUXILIARY.fullmatch(name) or name == ADGUARD_SETUP or RESOLVER.fullmatch(name))

UNIT_NAME = re.compile(r'^[A-Za-z0-9_.@:-]+\.(?:service|socket|timer|path)$')


def describe(paths):
    paths = sorted(str(p) for p in paths)
    
    return ', '.join(repr(p) for p in paths[:50]) + (f' (+{len(paths)-50} more)' if len(paths)>50 else '')


def file_hash(root, relative):
    from panel_core.backup_storage import open_file
    with open_file(Path(root)/relative, limit=MAX_FILE) as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid != 0 or info.st_gid != 0:
            raise ValueError('Legacy file ownership is not root:root.')
        data = stream.read(MAX_FILE+1)
    if len(data)>MAX_FILE:
        raise ValueError('Legacy file exceeds size limit.')
    return hashlib.sha256(data).hexdigest()


def classify(root, source):
    root, source = Path(root), Path(source)
    installed = d.code_files(root)
    incoming = d.select_scope(source, 'panel')
    obsolete = installed - incoming
    known = d.load_manifest(root, 'panel') | {Path(p) for p in security_state.RETIRED_PATHS}
    recognized, changed = {}, set()
    legacy_paths = {Path(p) for p in LEGACY_HASHES}
    
    
    for relative in legacy_paths - incoming - obsolete:
        if os.path.lexists(root/relative):
            changed.add(relative)
    for relative in obsolete & legacy_paths:
        expected = LEGACY_HASHES[relative.as_posix()]
        try:
            actual = file_hash(root, relative)
        except (OSError, ValueError, RuntimeError):
            changed.add(relative)
            continue
        if actual == expected:
            recognized[relative.as_posix()] = expected
        else:
            changed.add(relative)
    
    
    unknown = obsolete - known - {Path(p) for p in recognized}
    return {'recognized': dict(sorted(recognized.items())),
            'changed': sorted(str(p) for p in changed),
            'unknown': sorted(str(p) for p in unknown - changed),
            'obsolete_count': len(obsolete)}


def require_source(root, source):
    result = classify(root, source)
    if result['changed'] or result['unknown']:
        parts = []
        if result['changed']:
            parts.append('Changed or unsafe security-repair files: '+describe(result['changed']))
        if result['unknown']:
            parts.append('Unrecognized obsolete or custom source files: '+describe(result['unknown']))
        raise RuntimeError('; '.join(parts))
    return result['recognized']


def run_systemctl(*args):
    p = subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True, timeout=30, check=False)
    if p.returncode:
        raise RuntimeError('Cannot complete systemd inventory: '+args[0])
    return p.stdout


def auxiliary_units():
    names = set()
    for kind in ('service','socket','timer','path'):
        for command in ('list-unit-files','list-units'):
            args = [command, '--type='+kind, '--no-legend', '--no-pager', '--plain']
            if command == 'list-units': args.append('--all')
            for line in run_systemctl(*args).splitlines():
                fields=line.strip().lstrip('●').split()
                if fields and UNIT_NAME.fullmatch(fields[0]) and managed_auxiliary(fields[0]):
                    names.add(fields[0])
    return sorted(names)




PRESERVABLE_AUXILIARY = frozenset({
    'wgpanel-content-sources.service', 'wgpanel-content-sources.timer',
    'wgpanel-content-watchdog.service', 'wgpanel-content-watchdog.timer',
    'wgpanel-doh-library.service', 'wgpanel-doh-library.timer',
    'wgpanel-network-counters.service', 'wgpanel-network-counters.socket',
})





BROKER_UNIT = 'wgpanel-network-counters.service'
BROKER_SOCKET = 'wgpanel-network-counters.socket'
BROKER_SOURCE = 'scripts/network_broker.py'
BROKER_UNIT_SHA256 = '5e70c50815272a3413db604a2efa023c37d573af0d3a2cca7831b503aabfaf85'
BROKER_SOCKET_SHA256 = '7adafd8132d19596a6e70b62810d101f84514082251e060d761a2ca99df2c9db'


def credential_broker(root, content, data):
    """Recognize the inspected unit without executing or broadening it.

    LoadCredential copies the source into systemd's service credential
    directory before the service's InaccessiblePaths hides the source tree.
    Keeping the file is necessary even if the currently running broker works.
    """
    if hashlib.sha256(content.encode()).hexdigest()!=BROKER_UNIT_SHA256 or data.get('NeedDaemonReload')!='no':
        raise RuntimeError('Credential-backed network counter unit changed or is not reloaded: '+BROKER_UNIT)
    credentials=[]
    for raw in content.splitlines():
        line=raw.strip()
        if line.startswith('LoadCredential='):
            credentials.extend(shlex.split(line.split('=',1)[1]))
    source=str(root/BROKER_SOURCE)
    if (len(credentials)!=1 or not re.fullmatch(r'[A-Za-z0-9_.-]+:'+re.escape(source),credentials[0])
            or file_hash(root,Path(BROKER_SOURCE))!=LEGACY_HASHES[BROKER_SOURCE]):
        raise RuntimeError('Network counter credential source differs from the reviewed file: '+BROKER_UNIT)
    if (data.get('User')!='root' or data.get('Group')!='root' or data.get('WorkingDirectory')!='/'
            or data.get('ProtectSystem')!='strict' or data.get('ProtectHome')!='yes'
            or data.get('PrivateDevices')!='yes' or data.get('NoNewPrivileges')!='yes'
            or set(data.get('CapabilityBoundingSet','').lower().split())!={'cap_net_admin'}
            or data.get('AmbientCapabilities')!=''
            or set(data.get('RestrictAddressFamilies','').split())!={'AF_NETLINK','AF_UNIX'}
            or str(root) not in data.get('InaccessiblePaths','').split()
            or BROKER_SOCKET not in data.get('Requires','').split()
            or data.get('ExecStart','').count('argv[]=')!=1
            or not re.search(r'path=/usr/bin/python3 ; argv\[\]=/usr/bin/python3 -I -B(?: | ;)',data.get('ExecStart',''))):
        raise RuntimeError('Effective credential-backed counter sandbox differs: '+BROKER_UNIT)
    return {BROKER_SOURCE:LEGACY_HASHES[BROKER_SOURCE]}


def retained_source(auxiliary, recognized):
    """Return the one explicit credential dependency, never an arbitrary path."""
    keep=auxiliary.get(BROKER_UNIT,{}).get('retained_source',{})
    if keep:
        if (keep!={BROKER_SOURCE:LEGACY_HASHES[BROKER_SOURCE]}
                or recognized.get(BROKER_SOURCE)!=LEGACY_HASHES[BROKER_SOURCE]
                or auxiliary.get(BROKER_SOCKET,{}).get('unit_sha256')!=BROKER_SOCKET_SHA256):
            raise RuntimeError('Network counter credential or companion socket is not fully recognized.')
    return {Path(name) for name in keep}


def retirement_paths(before,incoming,auxiliary,recognized):
    keep=retained_source(auxiliary,recognized)
    if keep & incoming or not keep<=before:
        raise RuntimeError('Retained credential source collides with target release or is missing.')
    return before-incoming-keep


def _legacy_reference(text, root):
    return (str(root) in text or any(
        rel in text or rel.removesuffix('.py').replace('/', '.') in text
        for rel in LEGACY_HASHES
    ))


def _external_helper(command, root, name):
    
    
    if command.count('argv[]=') != 1 or command.count('path=') != 1:
        raise RuntimeError('Unrecognized auxiliary command: '+name)
    match = re.search(r'path=(/usr/bin/python3(?:\.[0-9]+)?) ; argv\[\]=([^;]+) ;', command)
    if not match:
        raise RuntimeError('Auxiliary service is not a direct system Python helper: '+name)
    try:
        args = shlex.split(match[2])
    except ValueError:
        raise RuntimeError('Unrecognized auxiliary arguments: '+name) from None
    if not args or args.pop(0) != match[1]:
        raise RuntimeError('Unrecognized auxiliary executable: '+name)
    while args and args[0] in ('-I','-B','-S','-u','-s','-E'):
        args.pop(0)
    if not args:
        raise RuntimeError('Missing auxiliary helper: '+name)
    path = Path(args[0])
    if (not path.is_absolute() or '..' in path.parts
            or path == root or root in path.parents
            or not any(base in path.parents for base in (Path('/usr/local/lib'),Path('/usr/local/libexec'),Path('/usr/local/sbin'),Path('/usr/local/bin'),Path('/opt'),Path('/etc')))):
        raise RuntimeError('Auxiliary helper location requires review: '+name)
    from panel_core.backup_storage import open_file
    try:
        with open_file(path, limit=MAX_FILE) as stream:
            info = os.fstat(stream.fileno())
            if info.st_uid != 0 or info.st_gid != 0:
                raise ValueError('ownership')
            raw = stream.read(MAX_FILE+1)
        content = raw.decode('utf-8')
    except (OSError, ValueError, RuntimeError):
        raise RuntimeError('Cannot verify external auxiliary helper: '+name) from None
    if len(raw)>MAX_FILE or _legacy_reference(content,root):
        raise RuntimeError('External auxiliary helper references installed or retired source: '+name)
    try: tree=ast.parse(content)
    except SyntaxError: raise RuntimeError('Auxiliary helper is not inspectable Python: '+name) from None
    forbidden={'panel_core','backend','services','reseller_portal','agent','scripts','models','app','config',
               'psycopg','psycopg2','sqlalchemy','flask_sqlalchemy','importlib','runpy'}
    for node in ast.walk(tree):
        if isinstance(node,ast.Import): modules=[x.name for x in node.names]
        elif isinstance(node,ast.ImportFrom):
            if node.level: raise RuntimeError('Auxiliary helper has relative imports: '+name)
            modules=[node.module or '']
        else: continue
        if any(m.split('.')[0] in forbidden for m in modules):
            raise RuntimeError('Auxiliary helper imports panel, database or dynamic-loading code: '+name)
    if re.search(r'(?<![A-Za-z0-9_])(?:DATABASE_URL|psql|pg_dump|wg-panel\.service|wg-provision\.service|wg-reseller-worker\.service)(?![A-Za-z0-9_])',content):
        raise RuntimeError('Auxiliary helper may access database or managed writers: '+name)
    return {'path':str(path), 'sha256':hashlib.sha256(raw).hexdigest()}


def validate_broker_environment(assignments):
    """The hash-pinned broker is not a general-purpose panel worker.

    Its interpreter is absolute and its existing PATH may intentionally be
    smaller. Only root-controlled standard directories are still permitted.
    No environment values are echoed on failure.
    """
    from scripts import root_service_migrate as units
    seen=set()
    safe_locales={'C','C.UTF-8','C.utf8','C.UTF8','C.utf-8','POSIX'}
    safe_python={'PYTHONNOUSERSITE','PYTHONDONTWRITEBYTECODE','PYTHONUNBUFFERED'}
    for assignment in assignments:
        key,sep,value=assignment.partition('=')
        if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',key):
            raise RuntimeError('Malformed credential-backed broker environment assignment: '+BROKER_UNIT)
        if key in seen:
            raise RuntimeError('Duplicate credential-backed broker environment variable: '+key+' ('+BROKER_UNIT+')')
        seen.add(key)
        if key=='PATH':
            
            
            if not units.standard_path(value,require_general_tools=False):
                raise RuntimeError('Credential-backed broker PATH is nonstandard or not root-controlled: '+BROKER_UNIT)
        elif key=='LC_ALL':
            if value not in safe_locales:
                raise RuntimeError('Credential-backed broker LC_ALL is not a supported C/POSIX locale: '+BROKER_UNIT)
        elif key in safe_python:
            if value!='1':
                raise RuntimeError('Credential-backed broker Python safety flag is not enabled: '+key+' ('+BROKER_UNIT+')')
        else:
            
            
            raise RuntimeError('Unrecognized credential-backed broker environment variable (value omitted): '+BROKER_UNIT)


@contextmanager
def adguard_maintenance_lock():
    """Use the same host lock as the setup and content-protection routes.

    No service changes, no DNS state changes. A manually launched root job
    that ignores this lock is outside the coordinated maintenance contract.
    """
    from panel_core.backup_storage import directory, checked
    with directory(Path('/run')) as parent:
        fd=os.open('wgpanel-adguard-setup.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
        try:
            checked(fd,private=True)
            if os.fstat(fd).st_uid != 0:
                raise RuntimeError('Unsafe AdGuard maintenance lock.')
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: raise RuntimeError('AdGuard or content-protection maintenance is in progress.') from None
            yield
        finally: os.close(fd)


def _effective_command(value, argv, name):
    
    
    if value.count('argv[]=')!=1 or value.count('path=')!=1:
        raise RuntimeError('Unexpected AdGuard command: '+name)
    m=re.search(r'path=([^;]+?) ; argv\[\]=([^;]+?) ;',value)
    if not m or m[1]!=argv[0] or shlex.split(m[2])!=argv or 'ignore_errors=yes' in value:
        raise RuntimeError('Unexpected AdGuard command: '+name)
    return argv


def _adguard_info(name):
    fields=('LoadState','ActiveState','SubState','FragmentPath','DropInPaths','NeedDaemonReload',
            'Transient','Type','User','Group','DynamicUser','WorkingDirectory','Environment','EnvironmentFiles',
            'ExecStart','ExecStartPre','ExecStartPost','ExecStop','ExecStopPost','ExecReload','ExecCondition',
            'MainPID','ControlPID','Result','ExecMainStatus','RemainAfterExit','Job','InvocationID',
            'Requires','Wants','PartOf','BindsTo','Conflicts','Requisite','PropagatesStopTo','StopPropagatedFrom',
            'NoNewPrivileges','CapabilityBoundingSet','AmbientCapabilities','ProtectSystem','ProtectHome',
            'PrivateTmp','PrivateDevices','ProtectKernelTunables','ProtectKernelModules','ProtectControlGroups',
            'RestrictSUIDSGID','RestrictAddressFamilies','StateDirectory','StateDirectoryMode','UMask')
    raw=run_systemctl('show',name,'--property='+','.join(fields))
    return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)


def _check_adguard_common(name,data):
    from scripts import root_service_migrate as units
    if (data.get('LoadState')!='loaded' or data.get('DropInPaths') or data.get('NeedDaemonReload')!='no'
        or data.get('DynamicUser','') not in ('','no') or data.get('EnvironmentFiles')
        or any(data.get(k) for k in ('ExecStartPost','ExecStop','ExecStopPost','ExecReload','ExecCondition'))):
        raise RuntimeError('Nonstandard AdGuard service or pending systemd changes: '+name)
    managed=set(units.PANEL_ROLES)|{d.WATCHDOG}
    for key in ('Requires','Wants','PartOf','BindsTo','Conflicts','Requisite','PropagatesStopTo','StopPropagatedFrom'):
        if set(data.get(key,'').split()) & managed:
            raise RuntimeError('AdGuard unit depends on panel writers: '+name)


def inspect_adguard_setup(root):
    """Preserve a completed transient job as status history, never rerun it."""
    from scripts.root_service_policy import read_unit
    name=ADGUARD_SETUP; data=_adguard_info(name); _check_adguard_common(name,data)
    path=Path('/run/systemd/transient')/name
    if (data.get('Transient')!='yes' or data.get('FragmentPath')!=str(path)
        or data.get('Type')!='oneshot' or data.get('RemainAfterExit')!='yes'
        or data.get('WorkingDirectory')!=str(root) or data.get('User','') not in ('','root')
        or data.get('Group','') not in ('','root') or data.get('ExecStartPre')):
        raise RuntimeError('Nonstandard AdGuard setup job: '+name)
    if (data.get('ActiveState')!='active' or data.get('SubState')!='exited'
        or data.get('MainPID')!='0' or data.get('ControlPID')!='0'
        or data.get('Result')!='success' or data.get('ExecMainStatus')!='0'
        or data.get('Job','') not in ('','0')):
        raise RuntimeError('AdGuard setup is not a completed successful job; resolve or finish it before upgrading: '+name)
    commands=[['/bin/sh',str(root/'scripts/setup_adguard.sh')],
              ['/usr/bin/python3',str(root/'scripts/uninstall_adguard.py')]]
    value=data.get('ExecStart',''); chosen=None
    for argv in commands:
        try: chosen=_effective_command(value,argv,name); break
        except RuntimeError: pass
    if chosen is None: raise RuntimeError('Unknown AdGuard maintenance command: '+name)
    if set(shlex.split(data.get('Environment',''))) != {'PATH=/usr/sbin:/usr/bin:/sbin:/bin','DEBIAN_FRONTEND=noninteractive'}:
        raise RuntimeError('Nonstandard AdGuard setup environment: '+name)
    content,_=read_unit(path)
    
    
    
    return {'unit_sha256':hashlib.sha256(content.encode()).hexdigest(),
            'kind':'completed-adguard-setup','invocation':data.get('InvocationID',''),
            'effective_sha256':hashlib.sha256(json.dumps([chosen,data.get('Environment'),data.get('Result')]).encode()).hexdigest()}


def _resolver_binary():
    from panel_core.backup_storage import open_file
    with open_file(RESOLVER_BINARY,limit=128*1024*1024) as stream:
        info=os.fstat(stream.fileno())
        if info.st_uid!=0 or info.st_gid!=0 or not info.st_mode&0o111:
            raise RuntimeError('Untrusted AdGuard Home executable.')
        digest=hashlib.sha256()
        for chunk in iter(lambda:stream.read(1024*1024),b''): digest.update(chunk)
    return digest.hexdigest()


def inspect_resolver(root,name):
    """Only the shipped template, on the four standard resolver ports."""
    from scripts import root_service_migrate as units
    from scripts.root_service_policy import read_unit
    match=RESOLVER.fullmatch(name)
    if not match: raise RuntimeError('Unsupported managed resolver: '+name)
    port=match[1]; data=_adguard_info(name); _check_adguard_common(name,data)
    template=units.SYSTEM/RESOLVER_TEMPLATE
    shipped=Path(__file__).resolve().parents[1]/'systemd'/RESOLVER_TEMPLATE
    content,_=read_unit(template)
    original=shipped.read_text().replace('ExecStartPre=/usr/bin/python3 -I -S /usr/local/lib/wgpanel-content-protection/content_protection_adguard.py seed %i','ExecStartPre=/usr/bin/install -m 0600 /etc/wgpanel-content-resolvers/%i/AdGuardHome.yaml /var/lib/wgpanel-dns-%i/AdGuardHome.yaml')
    if content not in (shipped.read_text(), original):
        raise RuntimeError('Managed resolver template differs from the shipped definition: '+name)
    identity='wgpanel-dns-'+port; state='/var/lib/'+identity
    required={'Transient':'no','FragmentPath':str(template),'Type':'simple','User':identity,'Group':identity,
              'WorkingDirectory':state,'StateDirectory':identity,'StateDirectoryMode':'0700','UMask':'0077',
              'NoNewPrivileges':'yes','CapabilityBoundingSet':'','AmbientCapabilities':'','ProtectSystem':'strict',
              'ProtectHome':'yes','PrivateTmp':'yes','PrivateDevices':'yes','ProtectKernelTunables':'yes',
              'ProtectKernelModules':'yes','ProtectControlGroups':'yes','RestrictSUIDSGID':'yes'}
    if any(data.get(k)!=v for k,v in required.items()) or data.get('Environment'):
        raise RuntimeError('Managed resolver effective sandbox or identity differs: '+name)
    if set(data.get('RestrictAddressFamilies','').split())!={'AF_UNIX','AF_INET','AF_INET6','AF_NETLINK'}:
        raise RuntimeError('Managed resolver address-family restriction differs: '+name)
    start=_effective_command(data.get('ExecStart',''),[str(RESOLVER_BINARY),'--no-check-update','--config',state+'/AdGuardHome.yaml','--work-dir',state],name)
    if content==original:
        pre=_effective_command(data.get('ExecStartPre',''),['/usr/bin/install','-m','0600','/etc/wgpanel-content-resolvers/'+port+'/AdGuardHome.yaml',state+'/AdGuardHome.yaml'],name)
    else:
        pre=_effective_command(data.get('ExecStartPre',''),['/usr/bin/python3','-I','-S','/usr/local/lib/wgpanel-content-protection/content_protection_adguard.py','seed',port],name)
    if data.get('ActiveState') not in ('active','inactive') or (data.get('ActiveState')=='active' and data.get('SubState')!='running'):
        raise RuntimeError('Managed resolver is not in a stable state: '+name)
    return {'kind':'managed-content-resolver','unit_sha256':hashlib.sha256(content.encode()).hexdigest(),
            'binary_sha256':_resolver_binary(),
            'effective_sha256':hashlib.sha256(json.dumps([required,start,pre],sort_keys=True).encode()).hexdigest()}






AUX_SET_FIELDS = frozenset(('Requires','Wants','PartOf','BindsTo','Conflicts','Requisite',
    'PropagatesStopTo','StopPropagatedFrom','After','Triggers','TriggeredBy',
    'CapabilityBoundingSet','AmbientCapabilities','RestrictAddressFamilies'))


def stable_auxiliary_properties(name, data):
    stable=dict(data)
    for key in AUX_SET_FIELDS & stable.keys():
        values=set(stable[key].split())
        if name.endswith('.service') and name.rsplit('.',1)[0]+'.timer' in PRESERVABLE_AUXILIARY and key in ('After','TriggeredBy'):
            
            
            values.discard(name.rsplit('.',1)[0]+'.timer')
        stable[key]=' '.join(sorted(values))
    if stable.get('ExecStart'):
        match=re.search(r'path=([^;]+?) ; argv\[\]=([^;]+?) ; ignore_errors=(yes|no) ;',stable['ExecStart'])
        if not match or stable['ExecStart'].count('argv[]=')!=1:
            raise RuntimeError('Unexpected effective auxiliary command: '+name)
        stable['ExecStart']=list(match.groups())
    return stable


def inspect_auxiliary(root, name):
    if name==ADGUARD_SETUP: return inspect_adguard_setup(root)
    if RESOLVER.fullmatch(name): return inspect_resolver(root,name)
    from scripts import root_service_migrate as units
    from scripts.root_service_policy import read_unit
    fields = ('LoadState','FragmentPath','DropInPaths','WorkingDirectory','User','Group','DynamicUser',
              'ExecStart','ExecStartPre','ExecStartPost','ExecStop','ExecStopPost','ExecReload','ExecCondition',
              'EnvironmentFiles','Environment','Requires','Wants','PartOf','BindsTo','Conflicts','Requisite',
              'PropagatesStopTo','StopPropagatedFrom','After','Triggers','TriggeredBy',
              'NeedDaemonReload','ProtectSystem','ProtectHome','PrivateDevices','NoNewPrivileges',
              'CapabilityBoundingSet','AmbientCapabilities','RestrictAddressFamilies','InaccessiblePaths')
    raw=run_systemctl('show',name,'--property='+','.join(fields))
    data=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
    path=units.SYSTEM/name
    if (data.get('LoadState')!='loaded' or data.get('FragmentPath')!=str(path)
            or data.get('DropInPaths') or data.get('NeedDaemonReload','no')!='no'
            or data.get('DynamicUser','') not in ('','no')):
        raise RuntimeError('Nonstandard auxiliary unit requires review: '+name)
    content,_=read_unit(path)
    kept={}
    if _legacy_reference(content,root) or _legacy_reference(raw,root):
        
        
        if name!=BROKER_UNIT or 'LoadCredential=' not in content:
            raise RuntimeError('Auxiliary unit references installed or retired source: '+name)
        kept=credential_broker(root,content,data)
    if data.get('EnvironmentFiles'):
        raise RuntimeError('Auxiliary unit environment file requires review: '+name)
    try: assignments=shlex.split(data.get('Environment',''))
    except ValueError: raise RuntimeError('Auxiliary unit environment requires review: '+name) from None
    if kept:
        validate_broker_environment(assignments)
    elif not set(assignments)<={'PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1','PYTHONUNBUFFERED=1'}:
        raise RuntimeError('Auxiliary unit environment requires review: '+name)
    if any(data.get(k) for k in ('ExecStartPre','ExecStartPost','ExecStop','ExecStopPost','ExecReload','ExecCondition')):
        raise RuntimeError('Auxiliary unit has additional execution hooks: '+name)
    managed=set(units.PANEL_ROLES)|{d.WATCHDOG}
    for key in ('Requires','Wants','PartOf','BindsTo','Conflicts','Requisite','PropagatesStopTo','StopPropagatedFrom'):
        deps=set(data.get(key,'').split())
        if deps & managed or any(AUXILIARY.fullmatch(dep) and dep not in PRESERVABLE_AUXILIARY for dep in deps):
            raise RuntimeError('Auxiliary unit has unmanaged writer or legacy dependencies: '+name)
    result={'unit_sha256':hashlib.sha256(content.encode()).hexdigest()}
    if name==BROKER_SOCKET and result['unit_sha256']==BROKER_SOCKET_SHA256 and data.get('NeedDaemonReload')!='no':
        raise RuntimeError('Credential-backed counter socket has pending systemd changes: '+name)
    if kept:
        result['retained_source']=kept
    elif name.endswith('.service'):
        result['helper']=_external_helper(data.get('ExecStart',''),root,name)
    else:
        expected=name.rsplit('.',1)[0]+'.service'
        if set(data.get('Triggers','').split())!={expected} or data.get('ExecStart'):
            raise RuntimeError('Unexpected auxiliary trigger target: '+name)
    
    
    
    stable=stable_auxiliary_properties(name,data)
    result['effective_sha256']=hashlib.sha256(json.dumps(stable,sort_keys=True).encode()).hexdigest()
    return result


def require_auxiliary_review(recognized, root=None):
    if not recognized and root is None:
        return {}
    recognized=recognized or {}
    blockers=auxiliary_units()
    if not blockers:
        return {}
    
    if root is None or any(name not in PRESERVABLE_AUXILIARY and name!=ADGUARD_SETUP and not RESOLVER.fullmatch(name) for name in blockers):
        raise RuntimeError('Recognized security-repair files; additional systemd units require reviewed migration: '+', '.join(blockers))
    root=Path(root)
    result, errors={},[]
    for name in blockers:
        try: result[name]=inspect_auxiliary(root,name)
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
            errors.append(str(exc) if type(exc) is RuntimeError else 'Cannot inspect auxiliary unit: '+name+' ('+type(exc).__name__+')')
    if errors: raise RuntimeError('; '.join(errors))
    retained_source(result,recognized)
    return result


def verify_retirement_snapshot(root, source, archive, state):
    """Revalidate immediately before overlay; prove retired bytes are backed up."""
    recognized = require_source(root, source)
    if recognized != state.get('legacy_retirement', {}):
        raise RuntimeError('Security-repair file inventory changed during maintenance.')
    auxiliary=require_auxiliary_review(recognized,root)
    previous=state.get('legacy_auxiliary',{})
    if auxiliary!=previous:
        changed=sorted(n for n in auxiliary.keys()|previous.keys() if auxiliary.get(n)!=previous.get(n))
        raise RuntimeError('Preserved auxiliary unit or helper changed during maintenance: '+', '.join(changed))
    if not recognized:
        return
    if d.code_files(root) != {Path(p) for p in state['before']}:
        raise RuntimeError('Installed source inventory changed during maintenance.')
    with tarfile.open(archive, 'r:gz') as snapshot:
        entries = {}
        for entry in snapshot:
            if entry.name in recognized:
                if entry.name in entries or not entry.isfile() or entry.size > MAX_FILE:
                    raise RuntimeError('Unsafe legacy file in recovery snapshot: '+entry.name)
                stream = snapshot.extractfile(entry)
                if stream is None:
                    raise RuntimeError('Missing legacy snapshot data: '+entry.name)
                with stream:
                    entries[entry.name] = hashlib.sha256(stream.read(MAX_FILE+1)).hexdigest()
        if entries != recognized:
            raise RuntimeError('Recovery snapshot does not contain exact security-repair files.')


def unit_report(root, name):
    from scripts import root_service_migrate as units
    from scripts.root_service_policy import expected_command
    
    try:
        raw = run_systemctl('show',name,'--property=LoadState,ActiveState,UnitFileState,User,Group,DynamicUser,WorkingDirectory,FragmentPath,DropInPaths,ExecStart,ExecStartPre,ExecStartPost,ExecStop,ExecStopPost,ExecReload,ExecCondition,Requires,Wants,PartOf,BindsTo,After,Triggers,TriggeredBy,ReadWritePaths,EnvironmentFiles')
    except RuntimeError:
        
        p = subprocess.run(['/usr/bin/systemctl','show',name,'--property=LoadState'],capture_output=True,text=True,timeout=20)
        if p.stdout.strip()=='LoadState=not-found':
            return {'unit':name,'LoadState':'not-found'}
        return {'unit':name,'inspection_error':'systemctl show failed'}
    data = dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
    result = {'unit':name, **{k:data.get(k,'') for k in ('LoadState','ActiveState','UnitFileState','User','Group','DynamicUser','WorkingDirectory','FragmentPath','DropInPaths')}}
    role = units.PANEL_ROLES.get(name)
    if role:
        legacy_path=units.SYSTEM/(name+'.d')/units.LEGACY_HOST_DROP
        if str(legacy_path) in data.get('DropInPaths','').split():
            try:
                result['legacy_host_override']=units.inspect_legacy_host_override(legacy_path,role,root)
            except (OSError,ValueError,RuntimeError) as exc:
                result['legacy_host_override_error']=str(exc) if type(exc) is RuntimeError else type(exc).__name__
    result['stock_execstart'] = (('argv[]='+expected_command(role,root)+' ;') in data.get('ExecStart','')) if role else None
    command_fields = ('ExecStart','ExecStartPre','ExecStartPost','ExecStop','ExecStopPost','ExecReload','ExecCondition')
    for field in command_fields:
        value = data.get(field,'')
        if not value:
            continue
        result.setdefault('commands',{})[field] = {
            'executable_paths': sorted(set(re.findall(r'(?:^|[ {;])path=(/[A-Za-z0-9_./+@-]+)(?=[ ;}]|$)',value))),
            'references_installation': str(root)+'/' in value,
            'legacy_references': sorted(rel for rel in LEGACY_HASHES if rel in value or (rel.endswith('.py') and re.search(r'(?<![A-Za-z0-9_])'+re.escape(Path(rel).stem)+r'(?![A-Za-z0-9_])',value))),
        }
    result['related_units'] = {field: [x for x in data.get(field,'').split() if UNIT_NAME.fullmatch(x) and (managed_auxiliary(x) or x in units.PANEL_ROLES or x==d.WATCHDOG)] for field in ('Requires','Wants','PartOf','BindsTo','After','Triggers','TriggeredBy') if data.get(field)}
    return result


def check(root, source):
    from scripts import major_upgrade, root_service_migrate as units
    result = {'installed_version': (root/'VERSION').read_text().strip(),
              'target_version': (source/'VERSION').read_text().strip(),
              'source_classification': classify(root,source), 'errors': []}
    try:
        major_upgrade.require_idle(root)
    except (OSError, ValueError, RuntimeError) as exc:
        result['errors'].append(str(exc))
    try:
        recognized = require_source(root,source)
        result['preserved_auxiliary']=require_auxiliary_review(recognized,root)
        result['retained_credential_sources']=sorted(str(p) for p in retained_source(result['preserved_auxiliary'],recognized))
    except (OSError, ValueError, RuntimeError) as exc:
        result['errors'].append(str(exc))
    try:
        names = set(units.PANEL_ROLES) | {d.WATCHDOG} | set(auxiliary_units())
        result['units'] = [unit_report(root,n) for n in sorted(names)]
        result['errors'].extend(row['legacy_host_override_error'] for row in result['units'] if row.get('legacy_host_override_error'))
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        result['errors'].append('Systemd inventory incomplete: '+type(exc).__name__)
    
    
    
    if 'preserved_auxiliary' not in result:
        try:
            active,entries=units.build_plan(root,'panel',allow_combined=True,
                allow_legacy_host=True)
            result['independent_service_plan']={'active':active,'units':[e['unit'] for e in entries]}
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
            result['errors'].append(str(exc) if type(exc) is RuntimeError else type(exc).__name__)
    try:
        active,entries,_,_,_ = major_upgrade.service_plan(root, legacy_recognized=result['source_classification']['recognized'])
        result['standard_service_plan'] = {'active':active, 'units':[e['unit'] for e in entries]}
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        
        
        result['errors'].append(str(exc) if type(exc) is RuntimeError else type(exc).__name__)
    result['errors']=list(dict.fromkeys(result['errors']))
    result['ready_for_further_preflight'] = not result['errors']
    result['note'] = 'Read-only source/systemd check; no database, package installation or service changes. Further migration checks still apply.'
    return result


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',type=Path,required=True)
    ap.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    args=ap.parse_args()
    if os.geteuid()!=0: ap.error('Run this metadata inspection as root.')
    result=check(args.root.absolute(),args.source.absolute())
    print(json.dumps(result,indent=2))
    return 0 if result['ready_for_further_preflight'] else 2


if __name__=='__main__': raise SystemExit(main())
