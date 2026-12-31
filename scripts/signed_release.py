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
        def chunks():
            # read1 returns after at most one buffered/raw read, so slow
            # trickle bodies cannot hide inside a large read(n) indefinitely.
            size = 0
            while True:
                if time.monotonic() >= deadline:
                    raise RuntimeError('Release asset exceeded download time limit.')
                chunk = response.read1(min(64 * 1024, limit - size + 1))
                if time.monotonic() >= deadline:
                    raise RuntimeError('Release asset exceeded download time limit.')
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise RuntimeError('Release asset exceeds its limit.')
                yield chunk
        if output is None:
            return b''.join(chunks())
        path = Path(output)
        created = False
        try:
            with path.open('xb') as stream:
                created = True
                for chunk in chunks():
                    stream.write(chunk)
        except BaseException:
            # Never remove an existing destination that rejected exclusive open.
            if created:
                path.unlink(missing_ok=True)
            raise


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


def trusted_update_transport(base_url):
    try:
        url = urlsplit(base_url)
        if url.username or url.password or not url.hostname or url.query or url.fragment:
            return False
        _ = url.port
        if url.scheme == 'https':
            return True
        if url.scheme != 'http':
            return False
        return ipaddress.ip_address(url.hostname).is_loopback
    except (ValueError,TypeError):
        return False


def latest_metadata(root, repo):
    try:
        data = authenticated_manifest(root,repo)
    except Exception:
        return {'release_verified':False,'detail':'Signed release unavailable. Check the installed public key, release assets and update history.'}
    return {'version':data['version'],'revision':data['revision'],'revision_short':data['revision'][:8], 'target':data['tag'],'source':'signed-release','release_verified':True,'url':f'https://github.com/{repo}/releases/tag/{data["tag"]}'}
