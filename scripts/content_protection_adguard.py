"""Native panel-owned AdGuard Home 1.0.1 instances (no system DNS changes)."""
import ipaddress
import hashlib
import time
import grp
import pwd
import subprocess
import sys
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

BINARY = Path('/usr/local/lib/wgpanel-content-protection/AdGuardHome')
RELEASE = 'v1.0.1'
SCHEMA = 35
PORTS = tuple(range(1053,1057))
WEB_OFFSET = 8000
CONFIG_ROOT = Path('/etc/wgpanel-content-resolvers')


def identity(port):
    if port not in PORTS: raise ValueError('Invalid resolver port')
    name = 'wgpanel-dns-'+str(port)
    u = pwd.getpwnam(name); g = grp.getgrnam(name)
    if (u.pw_uid == 0 or g.gr_gid == 0 or u.pw_gid != g.gr_gid or
        u.pw_shell not in ('/usr/sbin/nologin','/sbin/nologin') or u.pw_dir != '/nonexistent' or
        any(x.pw_uid == u.pw_uid or x.pw_gid == g.gr_gid for x in pwd.getpwall() if x.pw_name != name) or
        any(name in x.gr_mem for x in grp.getgrall() if x.gr_gid != g.gr_gid) or
        any(x != name for x in g.gr_mem)):
        raise RuntimeError('Unsafe resolver service identity: '+name)
    return u.pw_uid, g.gr_gid


def safe_dir(path, gid, mode, create=False):
    if create:
        try: path.mkdir(mode=mode)
        except FileExistsError: pass
        else:
            os.chown(path,0,gid); os.chmod(path,mode)
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_gid!=gid or stat.S_IMODE(st.st_mode)!=mode:
        raise RuntimeError('Unsafe resolver configuration directory: '+str(path))
    return path


def account_dirs(create=False):
    safe_dir(CONFIG_ROOT,0,0o755,create)
    for port in PORTS:
        name='wgpanel-dns-'+str(port)
        if create:
            try: pwd.getpwnam(name)
            except KeyError:
                subprocess.run(['useradd','--system','--user-group','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',name],check=True)
        _,gid=identity(port)
        safe_dir(CONFIG_ROOT/str(port),gid,0o750,create)
    return 'Four isolated non-login resolver accounts and configuration directories verified'


def publish_config(port, text):
    _,gid=identity(port)
    safe_dir(CONFIG_ROOT,0,0o755)
    folder=safe_dir(CONFIG_ROOT/str(port),gid,0o750)
    
    fd,path=tempfile.mkstemp(prefix='.profile-',dir=folder)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            f.write(text); f.flush()
            os.fchown(f.fileno(),0,gid); os.fchmod(f.fileno(),0o640); os.fsync(f.fileno())
        os.replace(path,folder/'AdGuardHome.yaml')
        dfd=os.open(folder,os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(path): os.unlink(path)



def check_binary(base):
    info = BINARY.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not os.access(BINARY, os.X_OK):
        raise RuntimeError('Unsafe AdGuard Home binary')
    result = base.run([str(BINARY),'--version'], timeout=5)
    version = result.stdout+' '+result.stderr
    if not re.search(r'\b'+re.escape(RELEASE)+r'(?![\w.-])', version):
        raise RuntimeError('Install the supported AdGuard Home '+RELEASE+' release')
    return RELEASE


def workdir(base, port):
    if port not in PORTS: raise ValueError('Invalid resolver port')
    return base.ROOT / ('adguard-'+str(port))


def create_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o077:
        raise RuntimeError('Unsafe resolver directory')
    return path


def bind_addresses(base, profile):
    
    
    rows = json.loads(base.run(['ip','-j','address','show']).stdout)
    names = set(profile['interfaces'])
    found = {n:set() for n in names}
    ownership = {}
    for row in rows:
        name = row.get('ifname')
        for a in row.get('addr_info',[]):
            if a.get('family') not in ('inet','inet6') or a.get('scope')!='global' or 'tentative' in a.get('flags',[]): continue
            addr=ipaddress.ip_address(a['local'])
            ownership.setdefault(str(addr),set()).add(name)
            if name in names:
                if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
                    raise ValueError('Invalid tunnel listener address')
                found[name].add(str(addr))
    for d in profile['devices']:
        if not found[d['name']]: raise ValueError('Selected tunnel has no usable listener address')
        for family in d['families']:
            if not any(ipaddress.ip_address(a).version==(4 if family=='inet' else 6) for a in found[d['name']]):
                raise ValueError('Selected tunnel address family unavailable')
    addrs=set().union(*found.values()) if found else set()
    if any(len(ownership[a])!=1 for a in addrs): raise ValueError('Duplicate tunnel listener addresses; resolve address conflicts first')
    return ['127.0.0.1']+(['::1'] if any('inet6' in d['families'] for d in profile['devices']) else [])+sorted(addrs)


def password_hash(base):
    
    r=base.run(['htpasswd','-niBC','12','wgpanel'],data=secrets.token_urlsafe(48)+'\n',timeout=15)
    value=r.stdout.strip().partition(':')[2]
    if not re.fullmatch(r'\$2[aby]\$12\$[./A-Za-z0-9]{53}',value):
        raise RuntimeError('Could not initialize private management credentials')
    return value


def _filter_rules(probe, blocked, doh_hosts):
    """After allow-list validation, ||parent^ also covers child.parent."""
    names = set(blocked)
    names.update(doh_hosts)
    names.add(probe)
    rules = []
    for name in sorted(names):
        parent = name.partition('.')[2]
        while parent and parent not in names:
            parent = parent.partition('.')[2]
        if not parent or name == probe:
            rules.append('||' + name + '^')
    return rules


class Prepared(str):
    """The exact YAML and local filter validated for one resolver."""
    def __new__(cls, text, artifact):
        obj = super().__new__(cls, text)
        obj.artifact = artifact
        return obj


def progress(stage):
    token = os.environ.get('WGPANEL_AG_JOB', '')
    if re.fullmatch('[a-f0-9]{32}', token):
        try:
            import engine_base
            engine_base.atomic(engine_base.ROOT/'progress.json', json.dumps({'id':token,'stage':stage}))
        except (OSError, ImportError):
            pass


def checksum(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def write_stream(path, chunks, gid=None):
    fd,tmp=tempfile.mkstemp(prefix='.filter-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as out:
            for chunk in chunks:
                out.write(chunk)
            out.flush()
            if gid is not None:
                os.fchown(fd,0,gid)
                os.fchmod(fd,0o640)
            os.fsync(fd)
        os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def copy_checked(source, dest, expected, gid=None):
    def chunks():
        digest=hashlib.sha256()
        with source.open('rb') as stream:
            for chunk in iter(lambda:stream.read(65536), b''):
                digest.update(chunk)
                yield chunk
        if digest.hexdigest()!=expected:
            raise ValueError('Local filter integrity check failed')
    write_stream(dest,chunks(),gid)


def compile_filter(base,categories,profile,*,report=True):
    import heapq
    from collections import OrderedDict
    if report: progress('lists')
    paths=[]
    total=0
    revisions=profile['category_revisions']
    for category,digest in sorted(revisions.items()):
        path=categories.path_for(base,category,digest)
        total+=path.stat().st_size
        if total>categories.MAX_PROFILE_BYTES:
            raise ValueError('Combined list data exceeds 48 MiB')
        if checksum(path)!=digest:
            raise ValueError('Category revision integrity check failed')
        paths.append(path)
    cache=create_dir(workdir(base,profile['port']))
    allowed=set(profile['allowed'])
    manual=sorted(set(profile['blocked']))
    key=hashlib.sha256(json.dumps([1,revisions,sorted(allowed),manual,base.PROBE],sort_keys=True).encode()).hexdigest()
    source=cache/('filter-'+key+'.txt')
    meta=source.with_suffix('.json')
    if meta.is_file() and source.is_file():
        try:
            saved=json.loads(meta.read_text())
            if saved['key']==key and checksum(source)==saved['sha256']:
                return dict(saved,path=source)
        except (OSError,KeyError,ValueError,TypeError):
            pass
    if report: progress('merge')
    def names(path):
        previous=''
        with path.open('rb') as stream:
            for raw in stream:
                name=raw.rstrip(b'\n').decode('ascii')
                if name<=previous or base.domain(name)!=name:
                    raise ValueError('List snapshot is not canonical. Reimport the list.')
                previous=name
                yield name
    def parents(name):
        while '.' in name:
            name=name.partition('.')[2]
            yield name
    ancestors={p for item in allowed for p in parents(item)}
    recent=OrderedDict()
    info={'key':key,'count':0,'sample':None}
    digest=hashlib.sha256()
    def rules():
        probe=('||'+base.PROBE+'^\n').encode()
        digest.update(probe)
        yield probe
        last=None
        unique=0
        for name in heapq.merge(manual,*(names(path) for path in paths)):
            if name==last: continue
            last=name
            unique+=1
            if unique>categories.MAX_PROFILE_DOMAINS:
                raise ValueError('Combined profile exceeds 1,200,000 unique domains')
            if name in allowed or (allowed and any(parent in allowed for parent in parents(name))):
                continue
            if name in ancestors:
                raise ValueError('An allowed subdomain overlaps a blocked parent')
            if any(parent in recent for parent in parents(name)): continue
            recent[name]=None
            if len(recent)>4096: recent.popitem(last=False)
            if info['sample'] is None: info['sample']=name
            info['count']+=1
            rule=('||'+name+'^\n').encode('ascii')
            digest.update(rule)
            yield rule
    write_stream(source,rules())
    info['sha256']=digest.hexdigest()
    write_stream(meta,[json.dumps(info).encode()])
    older=sorted((f for f in cache.glob('filter-*.txt') if f!=source),key=lambda f:f.stat().st_mtime,reverse=True)
    for old in older[1:]:
        old.unlink(missing_ok=True)
        old.with_suffix('.json').unlink(missing_ok=True)
    return dict(info,path=source)


def check_memory(count):
    if not count: return
    progress('memory')
    with open('/proc/meminfo') as stream:
        available=next((int(line.split()[1])//1024 for line in stream if line.startswith('MemAvailable:')),None)
    required=64+(count*240+1048575)//1048576
    if available is None or available<required:
        raise RuntimeError(f'Low memory. Estimated minimum {required} MiB available for {count:,} rules, found {available or 0} MiB. Choose fewer lists or use Family filtering.')


def seed_resolver(port):
    if port not in PORTS or os.geteuid()==0 or pwd.getpwuid(os.geteuid()).pw_name!='wgpanel-dns-'+str(port):
        raise RuntimeError('Invalid resolver identity')
    directory=CONFIG_ROOT/str(port)
    text=(directory/'AdGuardHome.yaml').read_bytes()
    filters=json.loads(text)['filters']
    if filters:
        entry=filters[0]
        expected=entry['name'].removeprefix('WGPanel-')
        if len(filters)!=1 or entry['id']!=1 or not re.fullmatch('[a-f0-9]{64}',expected):
            raise ValueError('Unexpected managed filter')
        dest=Path('data/filters')
        dest.mkdir(mode=0o700,parents=True,exist_ok=True)
        copy_checked(directory/'rules.txt',dest/'1.txt',expected)
    write_stream(Path('AdGuardHome.yaml'),[text])


def config(base, categories, profile, *, bind=None, digest=None, startup_probe=False):
    port=profile['port']; workdir(base,port)
    artifact=compile_filter(base,categories,profile) if profile.get('category_revisions') else None
    if startup_probe:
        if bind!=['127.0.0.1'] or profile.get('categories') or profile.get('blocked'):
            raise ValueError('Startup probe requires an empty loopback policy')
        path=create_dir(workdir(base,port))/'startup-test.txt'
        write_stream(path,[('||'+base.PROBE+'^\n').encode()])
        artifact={'path':path,'count':0,'sha256':checksum(path)}
    blocked=[] if artifact else categories.domains(base,profile)
    if profile['preset']=='custom' and not (blocked or artifact and artifact['count']):
        raise ValueError('Custom profile has no effective blocked domains')
    addresses=bind_addresses(base,profile) if bind is None else bind
    if not addresses or any(ipaddress.ip_address(a).is_unspecified for a in addresses): raise ValueError('Unsafe resolver listeners')
    
    
    
    import content_protection_doh as doh
    rules=_filter_rules(base.PROBE, blocked, doh.policy(base,categories,profile)['hosts'] if profile.get('restrict_doh') else [])
    filters=[]
    if artifact:
        rules.remove('||'+base.PROBE+'^')
        filters=[{'enabled':True,'id':1,'name':'WGPanel-'+artifact['sha256'],'url':str(CONFIG_ROOT/str(port)/'rules.txt')}]
    del blocked
    document={
        'schema_version':SCHEMA,
        'http':{'address':'127.0.0.1:'+str(port+WEB_OFFSET),'pprof':{'enabled':False},'doh':{'insecure_enabled':False}},
        'users':[{'name':'wgpanel','password':digest or password_hash(base)}],
        'auth_attempts':5,'block_auth_min':15,
        'dns':{'bind_hosts':addresses,'port':port,'upstream_dns':base.PRESETS[profile['preset']],
               'bootstrap_dns':['1.1.1.1','1.0.0.1'],'fallback_dns':[],
               'use_private_ptr_resolvers':False,'hostsfile_enabled':False,
               'cache_enabled':True,'cache_size':4194304,'cache_optimistic':False,
               'ratelimit':100,'ratelimit_subnet_len_ipv4':32,'ratelimit_subnet_len_ipv6':128,
               'refuse_any':True,'anonymize_client_ip':True,'handle_ddr':False,
               'edns_client_subnet':{'enabled':False},'max_goroutines':128},
        'filtering':{'protection_enabled':True,'filtering_enabled':True,'blocking_mode':'null_ip',
                     'blocked_response_ttl':30,'parental_enabled':False,'safebrowsing_enabled':False,
                     'safe_search':{'enabled':False},'filters_update_interval':0},
        'filters':filters,'whitelist_filters':[],'user_rules':rules,
        'querylog':{'enabled':False,'file_enabled':False},'statistics':{'enabled':False},
        'clients':{'runtime_sources':{'rdns':False,'arp':False,'dhcp':False,'hosts':False,'whois':False}},
        'dhcp':{'enabled':False},'tls':{'enabled':False},
    }
    
    return Prepared(json.dumps(document,ensure_ascii=True,indent=0)+'\n',artifact)


def validate(base, text, *, deadline=None):
    
    with tempfile.TemporaryDirectory(dir=base.ROOT) as folder:
        path=Path(folder)/'AdGuardHome.yaml'
        artifact=getattr(text,'artifact',None)
        if artifact:
            stage=Path(folder)/'data/filters'
            stage.mkdir(parents=True)
            copy_checked(artifact['path'],stage/'1.txt',artifact['sha256'])
            check_doc=json.loads(text)
            check_doc['filters'][0]['url']=str(artifact['path'])
            base.atomic(path,json.dumps(check_doc))
        else:
            base.atomic(path,text)
        progress('validate')
        size_mib=(len(text.encode('utf-8'))+1048575)//1048576
        rule_count=text.count('"||')
        budget=min(140,60+max(10*size_mib,15*((rule_count+49999)//50000)))
        if deadline is not None:
            remaining=int(deadline-time.monotonic())
            if remaining < 1:
                raise RuntimeError('AdGuard validation time exhausted before the next profile. Reduce combined list size.')
            budget=min(budget,remaining)
        try:
            base.run(['/usr/bin/nice','-n','10','/usr/bin/env','GOMEMLIMIT=32MiB','GOMAXPROCS=1',str(BINARY),'--check-config','--no-check-update','--config',str(path),'--work-dir',folder],timeout=budget)
        except subprocess.TimeoutExpired as exc:
            local_count=artifact['count']+1 if artifact else 0
            raise RuntimeError(f'AdGuard configuration check exceeded {budget} seconds ({rule_count:,} inline rules, {local_count:,} file rules). Check memory and CPU load.') from exc


def write_config(base, profile, text):
    folder=create_dir(workdir(base,profile['port']))
    artifact=getattr(text,'artifact',None)
    if artifact:
        _,gid=identity(profile['port'])
        safe_dir(CONFIG_ROOT,0,0o755)
        dest=safe_dir(CONFIG_ROOT/str(profile['port']),gid,0o750)
        copy_checked(artifact['path'],dest/'rules.txt',artifact['sha256'],gid)
    base.atomic(folder/'AdGuardHome.yaml',text)
    publish_config(profile['port'],text)


if __name__ == "__main__":
    if len(sys.argv)==3 and sys.argv[1]=='seed':
        seed_resolver(int(sys.argv[2]))
        sys.exit(0)
    if sys.argv[1:] != ["prepare-accounts"] or os.geteuid()!=0: sys.exit("Root account setup only")
    print(account_dirs(create=True))
