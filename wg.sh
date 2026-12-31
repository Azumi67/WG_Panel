#!/usr/bin/env bash
set -euo pipefail
umask 077
role=panel
if [[ ${EUID} -ne 0 ]]; then
  printf '%s\n' 'Run the independently reviewed WGPanel script as root.' >&2
  exit 1
fi
if [[ ! -x /usr/bin/python3 || ! -x /usr/bin/openssl ]]; then
  command -v apt-get >/dev/null || { echo 'Debian/Ubuntu apt is required.' >&2; exit 1; }
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -o Acquire::Retries=3
  apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confold python3 openssl ca-certificates
fi
exec /usr/bin/python3 -I - "$role" "$@" <<'WG_BOOTSTRAP_PY'
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.parse import urlsplit

TRUST_KEY = Path('/etc/wgpanel/update-public-key.pem')
MANIFEST = 'wgpanel-release.json'
SIGNATURE = 'wgpanel-release.sig'
ARCHIVE = 'wgpanel-release.zip'
MAX_ARCHIVE = 500 * 1024 * 1024
OPENSSL = '/usr/bin/openssl'


def read_trusted(path, limit, missing=False, owner=0):
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if missing:
            return None
        raise RuntimeError('Install the independently verified release public key first.') from None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1 or info.st_mode & 0o022:
            raise RuntimeError('Unsafe ownership or permissions on release trust state.')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError('Release trust state exceeds its limit.')
    return data


def load_trust_key(key_path=TRUST_KEY):
    key_path = Path(key_path)
    for directory in key_path.parents:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('Unsafe release public key directory.')
    return read_trusted(key_path, 4096)


def verify_signature(raw, signature, key_path=TRUST_KEY):
    if len(raw) > 16384 or len(signature) != 64:
        raise RuntimeError('Invalid release manifest or signature size.')
    key = load_trust_key(key_path)
    with tempfile.TemporaryDirectory(prefix='wg-release-verify-') as name:
        work = Path(name)
        (work/'key').write_bytes(key)
        (work/'manifest').write_bytes(raw)
        (work/'signature').write_bytes(signature)
        der = subprocess.run([OPENSSL, 'pkey', '-pubin', '-in', str(work/'key'), '-outform', 'DER'], capture_output=True, timeout=10)
        if der.returncode or len(der.stdout) != 44 or not der.stdout.startswith(bytes.fromhex('302a300506032b6570032100')):
            raise RuntimeError('Release trust key must be an Ed25519 public key.')
        result = subprocess.run([OPENSSL, 'pkeyutl', '-verify', '-pubin', '-inkey', str(work/'key'), '-rawin', '-in', str(work/'manifest'), '-sigfile', str(work/'signature')], capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError('Release signature verification failed.')


def unique_object(items):
    result = {}
    for k, v in items:
        if k in result:
            raise ValueError('Duplicate manifest field.')
        result[k] = v
    return result


def version_tuple(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2}', value):
        raise ValueError('Expected a stable three-component release version.')
    return tuple(map(int, value.split('.')))


def validate_manifest(raw, repo, target='latest'):
    data = json.loads(raw, object_pairs_hook=unique_object)
    fields = {'schema', 'repo', 'tag', 'version', 'revision', 'sequence', 'archive', 'size', 'sha256'}
    if not isinstance(data, dict) or set(data) != fields or type(data['schema']) is not int or data['schema'] != 1:
        raise ValueError('Unsupported release manifest.')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo) or data['repo'] != repo:
        raise ValueError('Release repository mismatch.')
    version_tuple(data['version'])
    if data['tag'] != 'v' + data['version'] or (target not in ('main', 'latest') and target != data['tag']):
        raise ValueError('Release tag mismatch.')
    if not isinstance(data['revision'], str) or not re.fullmatch(r'[a-f0-9]{40}', data['revision']):
        raise ValueError('Invalid release revision.')
    if type(data['sequence']) is not int or not 1 <= data['sequence'] <= 2**63-1:
        raise ValueError('Invalid release sequence.')
    if data['archive'] != ARCHIVE or type(data['size']) is not int or not 1 <= data['size'] <= MAX_ARCHIVE:
        raise ValueError('Invalid release archive metadata.')
    if not isinstance(data['sha256'], str) or not re.fullmatch(r'[a-f0-9]{64}', data['sha256']):
        raise ValueError('Invalid release digest.')
    return data


def floor_path(root):
    return Path(root)/'instance'/'signed_release_floor.json'


def check_floor(root, data):
    installed = (Path(root)/'VERSION').read_text().strip().lstrip('vV')
    if version_tuple(data['version']) < version_tuple(installed):
        raise RuntimeError('Release downgrade refused. Use reviewed local disaster recovery.')
    directory = floor_path(root).parent
    if directory.exists() or directory.is_symlink():
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise RuntimeError('Unsafe release state directory.')
    raw = read_trusted(floor_path(root), 4096, missing=True, owner=os.geteuid())
    if raw is not None:
        previous = json.loads(raw, object_pairs_hook=unique_object)
        if set(previous) != {'sequence','version','sha256','manifest_sha256'} or type(previous['sequence']) is not int or previous['sequence'] < 1:
            raise RuntimeError('Invalid persisted release floor.')
        if data['sequence'] < previous['sequence'] or version_tuple(data['version']) < version_tuple(previous['version']):
            raise RuntimeError('Previously observed release is newer.')
        if data['sequence'] == previous['sequence'] and any(data[k] != previous[k] for k in ('version','sha256','manifest_sha256')):
            raise RuntimeError('Release sequence was reused for different content.')


def record_floor(root, data):
    check_floor(root, data)
    path = floor_path(root)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.release-floor-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({k:data[k] for k in ('sequence','version','sha256','manifest_sha256')}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != 'https' or url.hostname not in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com') or url.username or url.password or url.port not in (None,443):
            raise RuntimeError('Unsafe release download redirect.')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def get_asset(repo, target, filename, limit, output=None):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo) or (target not in ('main','latest') and not re.fullmatch(r'v\d{1,9}\.\d{1,9}\.\d{1,9}', target)):
        raise ValueError('Invalid release channel.')
    channel = 'latest/download' if target in ('main','latest') else 'download/' + target
    url = f'https://github.com/{repo}/releases/{channel}/{filename}'
    req = Request(url, headers={'User-Agent':'WGPanel-Signed-Updater','Accept':'application/octet-stream','Cache-Control':'no-cache'})
    deadline = time.monotonic() + (180 if output else 15)
    with build_opener(ReleaseRedirect()).open(req, timeout=15 if output else 8) as response:
        if output is None:
            data = response.read(limit+1)
            if len(data)>limit:
                raise RuntimeError('Release asset exceeds its limit.')
            return data
        with Path(output).open('xb') as stream:
            size = 0
            while True:
                chunk = response.read(1024*1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit or time.monotonic() > deadline:
                    raise RuntimeError('Release archive exceeds download limit.')
                stream.write(chunk)


# The GitHub Latest label is reserved for the legacy bridge. The releases API
# supplies only discovery hints; the selected explicit tag must authenticate.
_STABLE_CACHE = {}


class CatalogRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError('Unexpected release catalog redirect.')


def _catalog_page(repo, page):
    url = f'https://api.github.com/repos/{repo}/releases?per_page=100&page={page}'
    request = Request(url, headers={'User-Agent':'WGPanel-Signed-Updater',
        'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'})
    deadline = time.monotonic() + 15
    with build_opener(CatalogRedirect()).open(request,timeout=8) as response:
        chunks=[]; size=0
        while True:
            if time.monotonic() >= deadline: raise RuntimeError('Release catalog timed out.')
            chunk=response.read1(min(65536,8*1024*1024-size+1))
            if not chunk: break
            size+=len(chunk)
            if size>8*1024*1024: raise RuntimeError('Release catalog too large.')
            chunks.append(chunk)
        data=json.loads(b''.join(chunks),object_pairs_hook=unique_object)
    if not isinstance(data,list) or len(data)>100:
        raise RuntimeError('Invalid release catalog.')
    return data


def stable_release_tag(repo):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo):
        raise ValueError('Invalid release repository.')
    cached=_STABLE_CACHE.get(repo)
    if cached and time.monotonic()-cached[0]<120:
        return cached[1]
    newest=None
    for page in range(1,21):
        releases=_catalog_page(repo,page)
        for release in releases:
            if not isinstance(release,dict): raise RuntimeError('Invalid release catalog entry.')
            if release.get('draft') is not False or release.get('prerelease') is not False:
                continue
            tag=release.get('tag_name','')
            if not isinstance(tag,str) or not tag.startswith('v'): continue
            try: version=version_tuple(tag[1:])
            except ValueError: continue
            # The coordinated stable channel begins at 5.0.0, not at the legacy bridge.
            if version >= (5,0,0) and (newest is None or version>newest):
                newest=version
        if len(releases)<100: break
    else:
        raise RuntimeError('Release catalog limit reached; select an explicit stable tag.')
    if newest is None: raise RuntimeError('No coordinated stable release is published.')
    tag='v'+'.'.join(map(str,newest))
    _STABLE_CACHE[repo]=(time.monotonic(),tag)
    return tag


def authenticated_manifest(root, repo, target='latest', *, key_path=TRUST_KEY, raw=None, signature=None):
    if raw is None:
        load_trust_key(key_path)
        if target in ('main','latest'): target=stable_release_tag(repo)
        raw = get_asset(repo,target,MANIFEST,16384)
        signature = get_asset(repo,target,SIGNATURE,64)
    verify_signature(raw,signature,key_path)
    data = validate_manifest(raw,repo,target)
    data['manifest_sha256'] = hashlib.sha256(raw).hexdigest()
    check_floor(root,data)
    return data


def verify_archive(path, data):
    digest = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''):
            size += len(chunk)
            if size > data['size']:
                raise RuntimeError('Release archive size mismatch.')
            digest.update(chunk)
    if size != data['size'] or digest.hexdigest() != data['sha256']:
        raise RuntimeError('Release archive digest or size mismatch.')


def stage_archive(root, repo, target, destination, local=None, *, key_path=TRUST_KEY):
    destination = Path(destination)
    if local is None:
        data = authenticated_manifest(root,repo,target,key_path=key_path)
        get_asset(repo,data['tag'],ARCHIVE,data['size'],destination)
    else:
        local = Path(local)
        def bounded(path, limit):
            with path.open('rb') as stream:
                raw = stream.read(limit+1)
            if len(raw)>limit:raise RuntimeError('Release sidecar exceeds its limit.')
            return raw
        data = authenticated_manifest(root,repo,target,key_path=key_path,raw=bounded(local.parent/MANIFEST,16384),signature=bounded(local.parent/SIGNATURE,64))
        with local.open('rb') as source, destination.open('xb') as output:
            size=0
            for chunk in iter(lambda:source.read(1024*1024),b''):
                size+=len(chunk)
                if size>data['size']:raise RuntimeError('Release archive size mismatch.')
                output.write(chunk)
    verify_archive(destination,data)
    return data



import argparse
import fcntl
import shutil
import sys

REPO = 'Azumi67/WG_Panel'

PROTECTED = {'.git', '.env', 'instance', 'venv', '.venv', 'backups', 'restore_snapshots', 'node_modules', '__pycache__', '.pytest_cache', '.mypy_cache', '.panel-update-backups', 'update_backups', 'db'}
PROTECTED_SUFFIXES = ('.pyc', '.pyo', '.db', '.sqlite', '.sqlite3', '.db-wal', '.db-shm', '.sqlite-wal', '.sqlite-shm', '.sqlite3-wal', '.sqlite3-shm', '.log', '.pem', '.key', '.p12', '.zip', '.tar', '.tar.gz', '.bak')

def protected(name):
    return (name in PROTECTED or name.startswith('.env.') and name not in ('.env.example','.env.sample')
            or name.lower().endswith(PROTECTED_SUFFIXES+('.env',)))

def extract_zip(archive, destination):
    import zipfile
    destination = Path(destination)
    destination.mkdir(parents=True,exist_ok=True)
    if destination.is_symlink() or any(destination.iterdir()):
        raise ValueError('Release extraction requires an empty, non-symlink staging directory.')
    with zipfile.ZipFile(archive) as z:
        members=z.infolist();seen=set();total=0
        if not members or len(members)>30000:raise ValueError('Invalid ZIP entry count.')
        for item in members:
            rel=Path(item.filename)
            mode=(item.external_attr>>16)&0xffff
            if not rel.parts or rel.is_absolute() or '..' in rel.parts or '\\' in item.filename or rel.as_posix() in seen or stat.S_IFMT(mode) not in (0,stat.S_IFDIR,stat.S_IFREG) or mode&0o6000:
                raise ValueError('Unsafe ZIP entry.')
            seen.add(rel.as_posix());total+=item.file_size
            if total>800*1024*1024:raise ValueError('ZIP exceeds extraction limits.')
        for item in members:
            rel=Path(item.filename)
            if any(part.lower() in {"docs", "tests", "__pycache__", ".pytest_cache", ".mypy_cache"} or part.lower().endswith(".md") or part.lower().startswith("readme") for part in rel.parts):
                continue
            path=destination/item.filename
            if item.is_dir():path.mkdir(parents=True,exist_ok=True)
            else:
                path.parent.mkdir(parents=True,exist_ok=True)
                with z.open(item) as src,path.open('xb') as dst:shutil.copyfileobj(src,dst,1024*1024)
                path.chmod(0o755 if path.suffix == '.sh' or (item.external_attr>>16)&0o111 else 0o644)
    for directory, _, _ in os.walk(destination):
        if Path(directory) != destination:
            Path(directory).chmod(0o755)
    return destination


def require_trusted_parent(parent):
    import stat
    for directory in (parent, *parent.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('Choose an existing, root-owned installation parent without writable or symbolic-link ancestors.')



def main():
    parser = argparse.ArgumentParser(description='Install authenticated WGPanel source and open its server installer.')
    parser.add_argument('--role', choices=('panel','node'), default=sys.argv[1])
    parser.add_argument('--destination', type=Path)
    parser.add_argument('--archive', type=Path, help='Local release ZIP; signed sidecars must be adjacent')
    parser.add_argument('--target', default='latest', help='Signed release tag or latest')
    parser.add_argument('--sha256', help='Explicit independently obtained SHA-256 for a reviewed local archive only')
    parser.add_argument('--source-only', action='store_true', help='Install verified source without starting the setup menu')
    parser.add_argument('--upgrade', action='store_true', help='Upgrade an intact existing installation; preserve runtime data')
    args = parser.parse_args(sys.argv[2:])
    if os.geteuid() != 0:
        parser.error('Run the independently reviewed bootstrap as root.')
    if args.sha256 and (not args.archive or not re.fullmatch(r'[a-fA-F0-9]{64}',args.sha256) or args.target != 'latest'):
        parser.error('--sha256 requires a local archive and cannot be combined with a release tag.')
    default = '/usr/local/bin/WG_Panel' if args.role == 'panel' else '/usr/local/bin/wg_panel'
    if args.upgrade and not args.destination:
        names = ('wg-panel.service','WG_Panel.service','wg_panel.service','wgpanel.service') if args.role=='panel' else ('wg-node-agent.service','wg-panel-agent.service','wg-node.service','wg_panel_agent.service','wgpanel-agent.service')
        roots=set()
        for name in names:
            if subprocess.run(['systemctl','is-active','--quiet',name],timeout=15).returncode: continue
            info=subprocess.run(['systemctl','show',name,'--property=WorkingDirectory','--value'],capture_output=True,text=True,check=True,timeout=15).stdout.strip()
            if info.startswith('/'):
                value=Path(info)
                roots.add(str(value.parent if args.role=='node' and value.name=='agent' else value))
        if len(roots)!=1: parser.error('Cannot identify one active installation; use --destination with the reviewed installed path.')
        default=roots.pop()
    destination = Path(os.path.abspath(str(args.destination or default)))
    if args.upgrade and args.source_only: parser.error('--upgrade and --source-only are mutually exclusive.')
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+',str(destination)):
        parser.error('Use an absolute installation path without spaces or special characters.')
    require_trusted_parent(destination.parent)
    lock = destination.parent / ('.'+destination.name+'.install.lock')
    fd = os.open(lock, os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,'r+') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise RuntimeError('Unsafe installer lock.')
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.upgrade:
            if destination.is_symlink() or not destination.is_dir() or not (destination/'VERSION').is_file() or (destination/'VERSION').is_symlink():
                raise RuntimeError('Intact existing WGPanel installation required.')
            info=destination.lstat()
            if info.st_uid!=0 or info.st_gid!=0 or info.st_mode&0o022: raise RuntimeError('Unsafe installation root requires review before executing legacy code.')
        elif destination.exists() or destination.is_symlink():
            raise FileExistsError('Destination already exists. Use --upgrade, never copy source over runtime state.')
        with tempfile.TemporaryDirectory(prefix='.wg-install-',dir=destination.parent) as directory:
            work = Path(directory)
            (work/'VERSION').write_text('0.0.0')
            archive = work/'release.zip'
            if args.sha256:
                with args.archive.open('rb') as src, archive.open('xb') as dst:
                    size=0
                    for chunk in iter(lambda:src.read(1024*1024),b''):
                        size+=len(chunk)
                        if size>MAX_ARCHIVE: raise RuntimeError('Archive exceeds size limit.')
                        dst.write(chunk)
                verify_archive(archive,{'size':size,'sha256':args.sha256.lower()})
                data=None
            else:
                data=stage_archive(destination if args.upgrade else work,REPO,args.target,archive,args.archive)
            source=extract_zip(archive,work/'source')
            if not (source/'VERSION').is_file():
                roots=list(source.iterdir())
                if len(roots)!=1 or not roots[0].is_dir(): raise RuntimeError('Invalid release layout.')
                source=roots[0]
            if (source/'UPGRADE-BRIDGE.json').is_file():
                raise RuntimeError('An intermediate compatibility package is not supported. Select the final signed release.')
            required=('VERSION','wg.py','app.py','requirements.txt','scripts/install_node_source.py','scripts/signed_release.py','scripts/deployment.py','agent/node.py','agent/node_agent.py','agent/protocols.py','agent/requirements.txt','scripts/install_native.py')
            if any(not (source/name).is_file() for name in required): raise RuntimeError('Incomplete release archive.')
            if any(protected(path.name) for path in source.rglob('*')): raise RuntimeError('Release contains protected runtime state.')
            version=(source/'VERSION').read_text().strip().lstrip('vV')
            version_tuple(version)
            if data:
                if version != data['version']: raise RuntimeError('Release version mismatch.')
                if not args.upgrade: record_floor(source,data)
            for path in source.rglob('*.py'):
                compile(path.read_bytes(),str(path),'exec')
            source.chmod(0o700)
            if args.upgrade:
                if not (source/'scripts/automatic_upgrade.py').is_file():
                    raise RuntimeError('This target lacks the automatic upgrade coordinator. Select the signed final release tag.')
                installed=version_tuple((destination/'VERSION').read_text().strip().lstrip('vV'))
                if not data and version_tuple(version)<=installed:
                    raise RuntimeError('Local candidate must be newer than the intact installed code. Do not copy it over the live installation first.')
                metadata=dict(data,source='signed-release',target=data['tag'],revision_short=data['revision'][:8]) if data else {'source':'reviewed-local','repo':REPO,'version':version,'target':'local-development','sha256':args.sha256.lower()}
                path=work/'upgrade-metadata.json'
                path.write_text(json.dumps(metadata),encoding='utf-8');path.chmod(0o600)
                status=destination/'instance'/('update_status.json' if args.role=='panel' else 'node_update_status.json')
                result=subprocess.run(['/usr/bin/python3','-I','-B',str(source/'scripts/automatic_upgrade.py'),'--root',str(destination),'--scope',args.role,'--status',str(status),'--metadata',str(path)],check=False)
                if result.returncode: raise RuntimeError('Upgrade did not complete. Inspect the private update status and migration journal before retrying.')
                print('Coordinated upgrade completed; existing data retained. Verify live functionality.',flush=True)
                return
            if destination.exists() or destination.is_symlink(): raise FileExistsError('Destination appeared during installation.')
            source.rename(destination)
            parent_fd=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(parent_fd)
            finally: os.close(parent_fd)
    print('Verified source installed at '+str(destination),flush=True)
    if not args.source_only:
        subprocess.run(['/usr/bin/python3','-I','-B',str(destination/'scripts/install_native.py'),'os',args.role],check=True)
        script=destination/('wg.py' if args.role=='panel' else 'agent/node.py')
        print('If setup is interrupted, resume with: sudo python3 '+str(script),flush=True)
        os.chdir(destination)
        tty = os.open('/dev/tty', os.O_RDONLY)
        os.dup2(tty, 0)
        os.close(tty)
        os.execv('/usr/bin/python3',['python3',str(script)])

try:
    main()
except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
    sys.exit('Installation refused: '+str(exc))
WG_BOOTSTRAP_PY
