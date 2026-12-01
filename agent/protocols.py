import argparse
import fcntl
import hashlib
import json
import platform
import re
import time
import grp
import os
import pwd
import shutil
import stat
import sys
import subprocess
import tempfile
from pathlib import Path

ROOT = Path('/opt/wgpanel/amneziawg')
RELEASES = {
    '2.0': {'tools': 'v1.0.20260618-2', 'tools_commit': '61e741780e8465a67a7d7fb6cffe14a8a15d624a', 'runtime': 'v0.2.19', 'runtime_commit': '1cc94272ca8e9e223a5fe76382f5880f09d3c12d'},
    '3.1': {'tools': 'v3.1.20260812', 'tools_commit': 'ee0f0a9aa34ff0a0da4b3433b9512781cfe02843', 'runtime': 'v3.1.20261116', 'runtime_commit': '08fe3d33bbb116be09a6183d02609311b8b0c9e8'},
}
BINARIES = ('awg', 'awg-quick', 'amneziawg-go')
BUILD_PATH = '/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
BUILD_USER = 'wgpanel-awg-build'
GO_VERSION = '1.26.11'
GO_HASHES = {'x86_64': ('amd64', '9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec'), 'aarch64': ('arm64', '6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e')}
GO_DOWNLOAD_SOURCES = ('https://go.dev/dl/', 'https://dl.google.com/go/')
PANEL_ROOT = Path(__file__).resolve().parents[1]
UNIT = 'wg-maintenance-protocol-' + hashlib.sha256(os.fsencode(PANEL_ROOT)).hexdigest()[:20] + '.service'



def safe_directory(path):
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022


def selection(root=None):
    root = ROOT if root is None else root
    try:
        if not safe_directory(root):
            return None
        marker = root / 'prepared.json'
        info = marker.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return None
        data = json.loads(marker.read_text())
        generation = data.get('generation')
        if generation not in RELEASES:
            return None
        if not safe_directory(root / generation) or not safe_directory(root / generation / 'bin'):
            return None
        for name in BINARIES:
            entry = (root / generation / 'bin' / name).lstat()
            if not stat.S_ISREG(entry.st_mode) or entry.st_uid != 0 or entry.st_mode & 0o022 or not entry.st_mode & 0o100:
                return None
        return generation
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def capabilities():
    selected = selection()
    prepared_release = {}
    if selected:
        try:
            marker = json.loads((ROOT/'prepared.json').read_text())
            prepared_release = {key: marker[key] for key in ('tools','runtime') if isinstance(marker.get(key),str) and re.fullmatch(r'v[0-9A-Za-z.\-]{1,40}',marker[key])}
        except (OSError,ValueError,TypeError):
            pass
    return {
        'wireguard': {'tools_present': bool(shutil.which('wg') and shutil.which('wg-quick')), 'management': True},
        'amneziawg': {
            'prepared_generation': selected,
            'rollback_generation': selection(ROOT/'.runtime-rollback'),
            'prepared_release': prepared_release,
            'available_releases': {generation:{key:release[key] for key in ('tools','runtime')} for generation,release in RELEASES.items()},
            'system_tools_present': bool(shutil.which('awg') or shutil.which('awg-quick') or shutil.which('amneziawg-go') or Path('/sys/module/amneziawg').exists()),
            'management': False,
            'state': 'prepared' if selected else 'not_prepared',
        },
    }


def managed_protocol(value):
    return value is None or value == '' or value == 'wireguard'


def build_account():
    try:
        account = pwd.getpwnam(BUILD_USER)
    except KeyError:
        subprocess.run(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', BUILD_USER], check=True, timeout=30)
        account = pwd.getpwnam(BUILD_USER)
    group = grp.getgrgid(account.pw_gid)
    locked = subprocess.run(['passwd', '-S', BUILD_USER], check=True, capture_output=True, text=True, timeout=15, env=dict(os.environ,LC_ALL='C')).stdout.split()
    if (account.pw_uid < 100 or account.pw_dir != '/nonexistent' or account.pw_shell != '/usr/sbin/nologin'
            or group.gr_name != BUILD_USER or set(os.getgrouplist(BUILD_USER, account.pw_gid)) != {account.pw_gid}
            or any(other.pw_uid == account.pw_uid and other.pw_name != BUILD_USER for other in pwd.getpwall())
            or any(other.pw_gid == account.pw_gid and other.pw_name != BUILD_USER for other in pwd.getpwall())
            or len(locked) < 2 or locked[1] not in ('L', 'LK')):
        raise RuntimeError('The reserved build account is not an isolated locked system account. Review it before retrying.')
    return account


def dependencies(report):
    packages = {'git':'git', 'make':'make', 'cc':'gcc', 'curl':'curl', 'tar':'tar', 'runuser':'util-linux', 'useradd':'passwd', 'wg':'wireguard-tools', 'iptables':'iptables', 'ip':'iproute2'}
    missing = [package for name, package in packages.items() if not shutil.which(name, path=BUILD_PATH)]
    if not Path('/usr/include/libmnl/libmnl.h').exists():
        missing.append('libmnl-dev')
    if missing:
        if not shutil.which('apt-get'):
            raise RuntimeError('Install the required build dependencies on this operating system before retrying.')
        report('dependencies', 'Installing missing build dependencies using APT.')
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l', NEEDRESTART_SUSPEND='1')
        subprocess.run(['apt-get', '-o', 'DPkg::Lock::Timeout=120', 'update'], env=env, check=True, timeout=600, stdin=subprocess.DEVNULL)
        subprocess.run(['apt-get', '-o', 'DPkg::Lock::Timeout=120', 'install', '-y', '--no-upgrade', '--no-install-recommends', *sorted(set(missing+['ca-certificates','build-essential']))], env=env, check=True, timeout=900, stdin=subprocess.DEVNULL)


def catalog_toolchains(report, directory, arch):
    report('toolchain', 'Checking the official Go release catalog for an available stable toolchain.')
    catalog = directory/'go-releases.json'
    try:
        subprocess.run(['curl','--fail','--location','--proto','=https','--proto-redir','=https','--retry','1','--connect-timeout','20','--max-time','60','--max-filesize','4194304','--output',str(catalog),'https://go.dev/dl/?mode=json'],check=True,timeout=150,stdin=subprocess.DEVNULL)
        if catalog.stat().st_size > 4194304:
            raise ValueError('Go catalog is too large.')
        releases = json.loads(catalog.read_text())
        if not isinstance(releases,list):
            raise ValueError('Invalid Go release catalog.')
        candidates = {}
        for release in releases:
            if not isinstance(release,dict) or release.get('stable') is not True:
                continue
            version = re.fullmatch(r'go(\d+)\.(\d+)\.(\d+)',str(release.get('version','')))
            if not version:
                continue
            parts = tuple(map(int,version.groups()))
            if parts < (1,25,0) or parts[0] != 1:
                continue
            files = release.get('files')
            if not isinstance(files,list):
                continue
            for file in files:
                if not isinstance(file,dict):
                    continue
                expected = f'go{version.group(0)[2:]}.linux-{arch}.tar.gz'
                sha = file.get('sha256')
                if (file.get('os') == 'linux' and file.get('arch') == arch and file.get('kind') == 'archive'
                        and file.get('filename') == expected and isinstance(sha,str) and re.fullmatch(r'[a-f0-9]{64}',sha)):
                    candidates[parts] = (version.group(0)[2:],sha)
        if candidates:
            latest = max(candidates)
            return [candidates[latest]]
        return []
    except (OSError,ValueError,subprocess.SubprocessError):
        return []
    finally:
        catalog.unlink(missing_ok=True)


def compiler_candidates():
    paths = [Path(part)/'go' for part in BUILD_PATH.split(':')]
    paths.extend(sorted(Path('/usr/lib').glob('go-*/bin/go')))
    paths.append(Path('/snap/bin/go'))
    return list(dict.fromkeys(paths))


def trusted_compiler(path):
    try:
        resolved = path.resolve(strict=True)
        for parent in set(path.parents) | set(resolved.parents):
            info = parent.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                return False
        info = resolved.stat()
        return stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and bool(info.st_mode & 0o111)
    except (OSError, RuntimeError):
        return False


def find_compiler(report, username=None, home=None):
    candidates = []
    arch = GO_HASHES.get(platform.machine())
    for path in compiler_candidates():
        if not trusted_compiler(path):
            continue
        path_env = str(path.parent)+':'+BUILD_PATH
        env = {'PATH':path_env,'GOTOOLCHAIN':'local','HOME':str(home or '/nonexistent')}
        command = [str(path),'version']
        if username:
            command = ['runuser','-u',username,'--','env','-i',*[k+'='+v for k,v in env.items()],*command]
        try:
            result = subprocess.run(command,env=env,capture_output=True,text=True,timeout=20,stdin=subprocess.DEVNULL)
        except (OSError,subprocess.SubprocessError):
            continue
        version = re.fullmatch(r'go version go(\d+)\.(\d+)\.(\d+) linux/([a-z0-9]+)\s*',result.stdout)
        if result.returncode or not version or (arch and version[4] != arch[0]):
            continue
        parts = tuple(map(int,version.groups()[:3]))
        if parts >= (1,25,0):
            candidates.append((parts,path,path_env))
    if not candidates:
        return None
    parts,path,path_env = max(candidates,key=lambda item:(item[1].parent != Path('/snap/bin'),item[0]))
    report('toolchain','Using installed Go '+'.'.join(map(str,parts))+' from '+str(path)+'.')
    return path_env


def apt_compiler(report, username=None, home=None):
    if not all(shutil.which(name,path=BUILD_PATH) for name in ('apt-get','apt-cache')):
        return None
    env = dict(os.environ, LC_ALL='C', DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l', NEEDRESTART_SUSPEND='1')
    try:
        report('toolchain','Checking configured APT repositories for Go 1.25 or newer.')
        subprocess.run(['apt-get','-o','DPkg::Lock::Timeout=120','update'],env=env,check=True,timeout=600,stdin=subprocess.DEVNULL)
        result = subprocess.run(['apt-cache','pkgnames','golang-1.'],env=env,check=True,capture_output=True,text=True,timeout=30)
        packages = {}
        for name in result.stdout.splitlines():
            match = re.fullmatch(r'golang-1\.(\d+)-go',name)
            if match and int(match[1]) >= 25:
                packages[int(match[1])] = name
        for minor in sorted(packages, key=lambda value:(value != 25,-value)):
            package = packages[minor]
            policy = subprocess.run(['apt-cache','policy',package],env=env,check=True,capture_output=True,text=True,timeout=30)
            candidate = re.search(r'^\s*Candidate:\s*(\S+)',policy.stdout,re.M)
            if not candidate or candidate[1] == '(none)':
                continue
            report('toolchain','Installing '+package+' from configured APT repositories.')
            subprocess.run(['apt-get','-o','DPkg::Lock::Timeout=120','install','-y','--no-install-recommends',package],env=env,check=True,timeout=900,stdin=subprocess.DEVNULL)
            path = find_compiler(report,username,home)
            if path:
                return path
        report('toolchain','No usable Go compiler found in the configured APT repositories.')
    except (OSError,subprocess.SubprocessError):
        report('toolchain','APT compiler installation was unavailable. Trying verified official archives.')
    return None


def go_path(report, directory, username=None, home=None):
    path = find_compiler(report,username,home)
    if path:
        return path
    path = apt_compiler(report,username,home)
    if path:
        return path
    arch = GO_HASHES.get(platform.machine())
    if not arch:
        raise RuntimeError('Install Go 1.25 or newer manually for this CPU architecture.')
    archive = directory / 'go.tar.gz'
    def candidates():
        yield GO_VERSION, arch[1]
        for version, digest in catalog_toolchains(report,directory,arch[0]):
            if version == GO_VERSION and digest != arch[1]:
                raise RuntimeError('The official Go catalog checksum differs from the pinned checksum.')
            if version != GO_VERSION:
                yield version,digest
    for version, expected_hash in candidates():
        filename = 'go'+version+'.linux-'+arch[0]+'.tar.gz'
        for source in GO_DOWNLOAD_SOURCES:
            archive.unlink(missing_ok=True)
            report('toolchain', f'Downloading Go {version} from {source.split("/")[2]}.')
            try:
                subprocess.run(['curl','--fail','--location','--proto','=https','--proto-redir','=https','--retry','2','--connect-timeout','20','--max-time','180','--max-filesize','268435456','--output',str(archive),source+filename], check=True, timeout=600, stdin=subprocess.DEVNULL)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                archive.unlink(missing_ok=True)
                continue
            digest = hashlib.sha256()
            with archive.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1024*1024), b''):
                    digest.update(chunk)
            if digest.hexdigest() != expected_hash:
                raise RuntimeError('Go toolchain checksum verification failed. No downloaded toolchain was installed.')
            subprocess.run(['tar','-xzf',str(archive),'-C',str(directory),'--no-same-owner'],check=True,timeout=120)
            archive.unlink()
            compiler = directory/'go/bin/go'
            result = subprocess.run([str(compiler),'version'],env={'PATH':BUILD_PATH,'GOTOOLCHAIN':'local'},capture_output=True,text=True,check=True,timeout=20)
            if not re.match(r'^go version go'+re.escape(version)+r' linux/'+re.escape(arch[0])+r'\s*$',result.stdout):
                raise RuntimeError('Downloaded Go toolchain reported an unexpected version or architecture.')
            report('toolchain', f'Go {version} verified.' + (' Selected from the official stable release catalog.' if version != GO_VERSION else ''))
            return str(compiler.parent)+':'+BUILD_PATH
    raise RuntimeError('No usable Go 1.25+ compiler was detected. APT and verified official archive installation were unsuccessful. Install a trusted Go package and retry.')


def artifact_stream(work, relative):
    parts = Path(relative).parts
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return os.fdopen(os.open(parts[-1],os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,dir_fd=fd),'rb')
    finally:
        os.close(fd)


def build_runtime(generation, username=None, report=None, *, destination=None):
    if os.geteuid() != 0:
        raise RuntimeError('Run protocol preparation as root.')
    if generation not in RELEASES:
        raise ValueError('Unsupported protocol generation.')
    if username not in (None, '', BUILD_USER):
        raise RuntimeError('A dedicated locked build account is now created automatically; omit --build-user.')
    report = report or (lambda state, message: print(message, flush=True))

    ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not all(safe_directory(p) for p in (ROOT.parent, ROOT)):
        raise RuntimeError('Unsafe protocol preparation directory.')
    fd = os.open(ROOT / 'prepare.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (ROOT/'.runtime-swap').exists():
            raise RuntimeError('An interrupted runtime transaction requires administrator review.')
        existing = selection()
        if destination is None and existing == generation:
            print('This generation is already prepared; no changes made.')
            return
        if destination is None and (existing or (ROOT / 'prepared.json').exists() or any((ROOT / v).exists() for v in RELEASES)):
            raise RuntimeError('A generation or incomplete bundle is already present. Review it before selecting another version.')
        if capabilities()['amneziawg']['system_tools_present'] or Path('/sys/module/amneziawg').exists():
            raise RuntimeError('An existing AmneziaWG runtime was detected. Preparation will not modify an existing installation.')
        if destination is not None and (destination.parent != ROOT or not destination.name.startswith('.candidate-') or not safe_directory(destination) or any(destination.iterdir())):
            raise RuntimeError('Unsafe runtime staging directory.')
        retained_interfaces(generation)
        dependencies(report)
        account = build_account()
        username = account.pw_name
        release = RELEASES[generation]
        with tempfile.TemporaryDirectory(prefix='.toolchain-', dir=ROOT) as toolchain, tempfile.TemporaryDirectory(prefix='wgpanel-awg-build-') as work:
            toolchain = Path(toolchain)
            toolchain.chmod(0o755)
            work = Path(work)
            os.chown(work, account.pw_uid, account.pw_gid)
            os.chmod(work, 0o700)
            path = go_path(report, toolchain, username, work)
            report('sources', 'Downloading and verifying pinned upstream source revisions.')
            def build(args, cwd=work, capture=False):
                command = ['runuser', '-u', username, '--', 'env', '-i', 'PATH='+path,
                           'HOME='+str(work), 'GOTOOLCHAIN=local', 'GIT_CONFIG_NOSYSTEM=1',
                           'GIT_CONFIG_GLOBAL=/dev/null', 'GIT_TERMINAL_PROMPT=0', *args]
                return subprocess.run(command, cwd=cwd, check=True, timeout=1800, text=True, capture_output=capture)
            for repo, key in (('amneziawg-tools', 'tools'), ('amneziawg-go', 'runtime')):
                build(['git', 'clone', '--depth', '1', '--branch', release[key], 'https://github.com/amnezia-vpn/'+repo+'.git', key])
                commit = build(['git', 'rev-parse', 'HEAD'], work / key, True).stdout.strip()
                if commit != release[key+'_commit']:
                    raise RuntimeError('Upstream source revision differs from the reviewed release reference.')
            report('building', 'Compiling AmneziaWG tools and userspace runtime.')
            build(['make', '-j2', 'wg'], work / 'tools' / 'src')
            build(['go', 'build', '-mod=readonly', '-trimpath', '-o', str(work/'amneziawg-go'), '.'], work / 'runtime')
            files = {'awg':work/'tools/src/wg', 'awg-quick':work/'tools/src/wg-quick/linux.bash', 'amneziawg-go':work/'amneziawg-go'}
            report('installing', 'Installing isolated runtime files.')
            with tempfile.TemporaryDirectory(prefix='.install-', dir=ROOT) as stage:
                stage = Path(stage)
                bundle = stage / generation
                target = bundle / 'bin'
                target.mkdir(parents=True, mode=0o755)
                for name, source in files.items():
                    with artifact_stream(work, source.relative_to(work)) as inp:
                        info = os.fstat(inp.fileno())
                        if not stat.S_ISREG(info.st_mode) or info.st_uid != account.pw_uid or not 0 < info.st_size <= 256*1024*1024:
                            raise RuntimeError('Invalid build artifact.')
                        with (target/name).open('xb') as out:
                            shutil.copyfileobj(inp, out)
                    (target/name).chmod(0o755)
                marker = stage / 'prepared.json'
                marker.write_text(json.dumps({'generation':generation, **release})+'\n')
                marker.chmod(0o644)
                output = ROOT if destination is None else destination
                os.replace(bundle, output/generation)
                os.replace(marker, output/'prepared.json')
        print('Runtime bundle installed. Verify the runtime before creating an interface. No live interface was changed.', flush=True)
    finally:
        os.close(fd)


def init_root():
    ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
    if not all(safe_directory(p) for p in (ROOT.parent, ROOT)):
        raise RuntimeError('Unsafe protocol preparation directory.')


def runtime_identity():
    generation = selection()
    if not generation:
        return None
    try:
        marker = ROOT/'prepared.json'
        files = [marker, *(ROOT/generation/'bin'/name for name in BINARIES)]
        identity = []
        for file in files:
            entry = file.stat()
            identity.append([entry.st_dev,entry.st_ino,entry.st_size,entry.st_mtime_ns])
        return {'generation':generation,'files':identity,'marker':hashlib.sha256(marker.read_bytes()).hexdigest()}
    except OSError:
        return None


def read_private_json(name):
    try:
        path=ROOT/name
        info=path.lstat()
        if safe_directory(ROOT) and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077:
            value=json.loads(path.read_text())
            return value if isinstance(value,dict) else {}
    except (OSError,ValueError,TypeError):
        pass
    return {}


def successful_test(job, generation):
    return bool(generation and job.get('generation') == generation and job.get('state') == 'completed' and str(job.get('message','')).startswith('Isolated runtime test passed.'))


def remember_verification(identity):
    if not identity:
        return
    fd,name=tempfile.mkstemp(prefix='.verified-',dir=ROOT)
    try:
        with os.fdopen(fd,'w') as stream:
            json.dump(identity,stream);stream.flush();os.fsync(stream.fileno())
        os.replace(name,ROOT/'verified.json')
    finally:
        Path(name).unlink(missing_ok=True)


def is_verified(job):
    identity=runtime_identity()
    return bool(identity and (read_private_json('verified.json') == identity or (not (ROOT/'verified.json').exists() and successful_test(job,identity['generation']))))


def write_job(state, message, generation):
    init_root()
    identity=runtime_identity()
    previous=read_private_json('job.json')
    # Preserve the last verified installed bundle before replacing job history.
    if identity and not (ROOT/'verified.json').exists() and successful_test(previous,identity['generation']):
        remember_verification(identity)
    if identity and successful_test({'state':state,'message':message,'generation':generation},identity['generation']):
        remember_verification(identity)
    fd, name = tempfile.mkstemp(prefix='.job-', dir=ROOT)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({'state':state,'message':message,'generation':generation,'updated_at':int(time.time())},stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, ROOT/'job.json')
    finally:
        Path(name).unlink(missing_ok=True)
    print('[WG Panel protocol] '+state+': '+message, flush=True)


def job_active():
    result = subprocess.run(['systemctl','show',UNIT,'--property=LoadState,ActiveState'],capture_output=True,text=True,timeout=10)
    fields = dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
    if fields.get('LoadState') == 'not-found':
        return False
    state = fields.get('ActiveState')
    if result.returncode or state not in ('active','activating','deactivating','reloading','inactive','failed','maintenance','refreshing'):
        raise RuntimeError('Could not inspect the protocol service.')
    return state not in ('inactive','failed')


def web_status():
    status = capabilities()
    job = None
    try:
        path = ROOT/'job.json'
        if safe_directory(ROOT) and stat.S_ISREG(path.lstat().st_mode) and path.stat().st_uid == 0 and not path.stat().st_mode & 0o077:
            job = json.loads(path.read_text())
            if not isinstance(job, dict): job = None
    except (OSError,ValueError,TypeError):
        pass
    if job and job.get('state') not in ('completed','failed') and time.time()-job.get('updated_at',0)>30:
        try:
            if not job_active():
                job = dict(job,state='failed',message='The preparation service stopped. Review its journal before retrying.')
        except (OSError, RuntimeError, subprocess.SubprocessError):
            job = dict(job,state='unknown',message='Could not check the preparation service. Review its journal before retrying.')
    return {'inventory':status,'job':job,'verified':is_verified(job or {}),'journal':'journalctl -u '+UNIT+' -n 150 --no-pager'}


def web_preflight(node=False):
    if node:
        from scripts import deployment
        if os.geteuid() != 0 or not shutil.which('systemd-run') or Path('/.dockerenv').exists() or str(os.getenv('DOCKER_MODE','')).lower() in ('1','true','yes','on'):
            raise RuntimeError('Remote preparation requires a standard root systemd Node installation.')
        if deployment.lock_active(PANEL_ROOT):
            raise RuntimeError('A Node deployment is already running.')
        return
    from scripts import startup_upgrade as startup, postgres_restore, deployment
    if os.geteuid() != 0 or not shutil.which('systemd-run') or not startup.standard_panel():
        raise RuntimeError('Web preparation requires a standard root systemd panel installation. Use the server CLI otherwise.')
    if startup.active_maintenance() or startup.manual_migration_running() or postgres_restore.active() or postgres_restore.blocked() or deployment.lock_active(PANEL_ROOT):
        raise RuntimeError('Another maintenance operation is active or needs review.')


def retained_interfaces(generation, *, offline=False):
    from agent import awg_interfaces
    directory = ROOT/'interfaces'
    if not directory.exists() and not directory.is_symlink():
        return []
    if not safe_directory(directory):
        raise RuntimeError('Unsafe AWG interface directory.')
    rows = awg_interfaces.records()
    if {p.name for p in directory.iterdir()} - {'.lock', *(r['name'] for r in rows)}:
        raise RuntimeError('Unexpected AWG records. Review them before runtime maintenance.')
    if any(r['generation'] != generation for r in rows):
        raise RuntimeError('Existing interfaces require their original AWG generation. Back up and remove those interfaces before switching generations.')
    if offline:
        for row in rows:
            name = row['name']
            if not row.get('managed'):
                raise RuntimeError('Remove or adopt legacy test interfaces before runtime maintenance.')
            awg_interfaces.service_owned(row)
            if (awg_interfaces.active(name) != 'inactive' or awg_interfaces.boot_state(name) != 'disabled'
                    or Path('/sys/class/net', name).exists() or Path('/run/amneziawg', name+'.sock').exists()):
                raise RuntimeError(f'Stop {name} and disable its boot activation before runtime maintenance. Its configuration and peers will be retained.')
    return rows


def removal_preflight(generation):
    from agent import awg_interfaces
    if selection() != generation:
        raise RuntimeError('The selected managed runtime is not installed.')
    if capabilities()['amneziawg']['system_tools_present']:
        raise RuntimeError('An external AWG runtime exists. Review it over SSH before removing the managed runtime.')
    rows = retained_interfaces(generation, offline=True)
    expected = {awg_interfaces.unit(row['name']) for row in rows}
    actual = {p.name for p in awg_interfaces.SYSTEMD.glob(awg_interfaces.PREFIX+'*.service')}
    if actual != expected:
        raise RuntimeError('Unmatched AWG services remain. Review interfaces before maintenance.')
    result = subprocess.run(['systemctl','list-units','--all','--type=service','--plain','--no-legend',awg_interfaces.PREFIX+'*.service'],check=True,capture_output=True,text=True,timeout=10)
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] not in expected or fields[2] != 'inactive':
            raise RuntimeError('AWG services are active or unavailable. Stop the interfaces first.')
    if any(Path('/run/amneziawg').glob('*.sock')):
        raise RuntimeError('AWG control sockets remain. Stop interfaces first.')
    bundle = ROOT/generation
    if set(p.name for p in bundle.iterdir()) != {'bin'} or set(p.name for p in (bundle/'bin').iterdir()) != set(BINARIES):
        raise RuntimeError('Unexpected runtime files found. Review the installation over SSH.')


def remove_runtime(generation, report):
    if os.geteuid() != 0:
        raise RuntimeError('Runtime removal requires root.')
    init_root()
    fd = os.open(ROOT/'prepare.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if (ROOT/'.runtime-swap').exists() or (ROOT/'.runtime-swap').is_symlink():
            raise RuntimeError('Resolve the interrupted runtime transaction before uninstalling.')
        previous = ROOT/'.runtime-rollback'
        if (previous.exists() or previous.is_symlink()) and not selection(previous):
            raise RuntimeError('Review the invalid rollback bundle before uninstalling.')
        removal_preflight(generation)
        report('removing','Removing the managed runtime. Go and WireGuard are retained.')
        stage = Path(tempfile.mkdtemp(prefix='.removed-',dir=ROOT))
        marker = ROOT/'prepared.json'
        try:
            os.replace(marker,stage/'prepared.json')
            try:
                os.replace(ROOT/generation,stage/generation)
            except OSError:
                os.replace(stage/'prepared.json',marker)
                raise
        except OSError:
            if not any(stage.iterdir()):
                stage.rmdir()
            raise
        shutil.rmtree(stage)
    finally:
        os.close(fd)



def replacement_preflight(generation, rollback=False):
    current = selection()
    if not current:
        raise RuntimeError('Prepare a managed runtime first.')
    removal_preflight(current)
    retained_interfaces(generation)
    previous = ROOT/'.runtime-rollback'
    if rollback:
        if selection(previous) != generation:
            raise RuntimeError('No valid rollback bundle for this generation.')
    elif previous.exists() or previous.is_symlink():
        raise RuntimeError('A rollback bundle already exists. Roll back or archive it over SSH before replacing again.')
    if (ROOT/'.runtime-swap').exists():
        raise RuntimeError('An interrupted runtime transaction requires administrator review.')


def exchange_runtime(candidate, generation):
    old = selection()
    if not old or selection(candidate) != generation:
        raise RuntimeError('Invalid runtime replacement.')
    previous = ROOT/'.runtime-rollback'
    rollback = candidate == previous
    transaction = ROOT/'.runtime-swap'
    transaction.mkdir(mode=0o700)
    try:
        moves = [(ROOT/old,transaction/old),(ROOT/'prepared.json',transaction/'prepared.json'),(candidate/generation,ROOT/generation),(candidate/'prepared.json',ROOT/'prepared.json')]
        completed = []
        try:
            for src,dst in moves:
                os.replace(src,dst); completed.append((src,dst))
            if selection() != generation:
                raise RuntimeError('Published runtime failed validation.')
            if rollback:
                previous.rmdir()
            os.replace(transaction,previous)
        except Exception:
            if rollback and not previous.exists():
                previous.mkdir(mode=0o700)
            for src,dst in reversed(completed):
                os.replace(dst,src)
            raise
    finally:
        if transaction.exists() and not any(transaction.iterdir()):
            transaction.rmdir()


def replace_runtime(generation, report, *, rollback=False):
    replacement_preflight(generation,rollback)
    if rollback:
        candidate = ROOT/'.runtime-rollback'
        verify_runtime(generation,report,candidate)
        replacement_preflight(generation,True)
        exchange_runtime(candidate,generation)
        return
    with tempfile.TemporaryDirectory(prefix='.candidate-',dir=ROOT) as temp:
        candidate = Path(temp)
        build_runtime(generation,report=report,destination=candidate)
        verify_runtime(generation,report,candidate)
        replacement_preflight(generation)
        exchange_runtime(candidate,generation)

def enqueue(generation, *, node=False, verify=False, remove=False, replace=False, rollback=False):
    if sum((verify,remove,replace,rollback)) > 1 or (node and (replace or rollback)):
        raise ValueError('Select one runtime operation.')
    if not isinstance(generation,str) or generation not in RELEASES:
        raise ValueError('Select AmneziaWG 2.0 or 3.1.')
    web_preflight(node=True) if node else web_preflight()
    init_root()
    fd = os.open(ROOT/'submit.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if job_active():
            raise RuntimeError('Protocol preparation is already running.')
        lockfd = os.open(ROOT/'prepare.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Protocol preparation is already running from the CLI.') from None
        finally:
            os.close(lockfd)
        if (ROOT/'.runtime-swap').exists():
            raise RuntimeError('An interrupted runtime transaction requires administrator review.')
        inventory = capabilities()['amneziawg']
        if remove:
            removal_preflight(generation)
        if replace or rollback:
            replacement_preflight(generation,rollback)
        if verify and inventory['prepared_generation'] != generation:
            raise RuntimeError('Prepare the selected generation before testing it.')
        if not verify and not remove and not replace and not rollback and inventory['prepared_generation'] == generation:
            # Retrying preparation on the same installed bundle is a verification job.
            verify = True
        if not verify and not remove and not replace and not rollback and (inventory['prepared_generation'] or inventory['system_tools_present'] or Path('/sys/module/amneziawg').exists()):
            raise RuntimeError('A runtime already exists. This release does not replace it automatically.')
        if not (verify or remove or replace or rollback):
            retained_interfaces(generation)
        write_job('queued','Preparing runtime removal.' if remove else 'Starting an isolated runtime test.' if verify else 'Preparing installation and verification.',generation)
        try:
            command = ['systemd-run','--unit='+UNIT,'--collect','--no-block','--property=Type=exec','--property=RuntimeMaxSec=7200','--property=Nice=10','--property=WorkingDirectory='+str(PANEL_ROOT),str(PANEL_ROOT/('agent/venv/bin/python' if node else 'venv/bin/python')),'-u','-m','agent.protocols','node-web-run' if node else 'web-run','--generation',generation]
            if verify:
                command.append('--verify')
            if remove:
                command.append('--remove')
            if replace:
                command.append('--replace')
            if rollback:
                command.append('--rollback')
            subprocess.run(command,check=True,timeout=30,capture_output=True,text=True)
        except (OSError,subprocess.SubprocessError):
            write_job('failed','Could not start the installation service. Check systemd logs.',generation)
            raise RuntimeError('Could not start the installation service.') from None
        return web_status()
    finally:
        os.close(fd)


def verify_runtime(generation, report, candidate=None):
    if (selection() if candidate is None else selection(candidate)) != generation:
        raise RuntimeError('The prepared generation does not match the requested runtime.')
    if not Path('/dev/net/tun').exists():
        raise RuntimeError('TUN is not available. Enable /dev/net/tun on this server or VPS.')
    if Path('/var/run').resolve() != Path('/run') or not shutil.which('unshare',path=BUILD_PATH):
        raise RuntimeError('This host does not support the isolated runtime test.')
    report('testing','Testing the userspace TUN device and AWG control API inside private network and mount namespaces.')
    subprocess.run(['unshare','--net','--mount','--pid','--fork','--kill-child','--propagation','private',sys.executable,str(Path(__file__).resolve()),'verify-isolated','--generation',generation,*(['--candidate',str(candidate)] if candidate is not None else [])],check=True,timeout=45,stdin=subprocess.DEVNULL,env={'PATH':BUILD_PATH,'HOME':'/nonexistent'})


def verify_isolated(generation, candidate=None):
    if candidate is not None and (candidate.parent != ROOT or not (candidate.name.startswith('.candidate-') or candidate.name == '.runtime-rollback') or not safe_directory(candidate)):
        raise RuntimeError('Unsafe verification bundle.')
    if os.geteuid() != 0 or (selection() if candidate is None else selection(candidate)) != generation:
        raise RuntimeError('Prepared runtime required.')
    for namespace in ('net','mnt'):
        if os.readlink('/proc/self/ns/'+namespace) == os.readlink('/proc/1/ns/'+namespace):
            raise RuntimeError('Refusing to test outside private namespaces.')
    subprocess.run(['mount','-t','tmpfs','-o','mode=0755,nosuid,nodev,noexec','tmpfs','/run'],check=True,timeout=5)
    root = (ROOT if candidate is None else candidate)/generation/'bin'
    awg = str(root/'awg')
    name = 'awgsanity0'
    process = subprocess.Popen([str(root/'amneziawg-go'),'-f',name],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def command(*args, input=None):
        return subprocess.run([awg,*args],input=input,text=True,capture_output=True,check=True,timeout=5).stdout.strip()
    try:
        deadline = time.monotonic()+10
        while not Path('/run/amneziawg',name+'.sock').is_socket():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError('AmneziaWG did not start its private control socket.')
            time.sleep(.1)
        private_key = command('genkey')
        public_key = command('pubkey',input=private_key+'\n')
        if not re.fullmatch(r'[A-Za-z0-9+/]{43}=',public_key):
            raise RuntimeError('Runtime returned an invalid public key.')
        command('set',name,'private-key','/dev/stdin',input=private_key+'\n')
        if command('show',name,'public-key') != public_key:
            raise RuntimeError('Runtime control API key verification failed.')
        subprocess.run(['ip','link','set','dev',name,'up'],check=True,timeout=5,capture_output=True)
        print('Isolated TUN creation, key generation, control API and interface activation passed.',flush=True)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


def run_web(generation, *, node=False, verify=False, remove=False, replace=False, rollback=False):
    from scripts import deployment
    from contextlib import nullcontext
    if node:
        from agent.node_agent import _node_ops_locked
        guard = _node_ops_locked()
    else:
        from scripts import startup_upgrade as startup, postgres_restore
        guard = nullcontext()
    try:
        with deployment.deployment_lock(PANEL_ROOT), guard:
            if not node and (startup.active_maintenance() or startup.manual_migration_running() or postgres_restore.active() or postgres_restore.blocked()):
                raise RuntimeError('Another maintenance operation is active or needs review.')
            report = lambda state,message:write_job(state,message,generation)
            if replace or rollback:
                replace_runtime(generation,report,rollback=rollback)
                write_job('completed','Isolated runtime test passed. Runtime replacement completed; previous bundle retained.',generation)
            elif remove:
                remove_runtime(generation,report)
                write_job('completed','Managed runtime removed. Interface files are retained. Reinstall their original generation before starting them.',generation)
            elif verify:
                verify_runtime(generation,report)
                write_job('completed','Isolated runtime test passed.',generation)
            else:
                build_runtime(generation, report=report)
                verify_runtime(generation,report)
                write_job('completed','Isolated runtime test passed. Installation and verification completed.',generation)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        print(str(exc),flush=True)
        write_job('failed','Preparation failed: '+str(exc)[:400],generation)
        raise


def main():
    parser = argparse.ArgumentParser(description='Inspect or prepare one managed AmneziaWG runtime per host.')
    parser.add_argument('action', choices=('status', 'prepare', 'web-run', 'node-web-run', 'verify-isolated'))
    parser.add_argument('--generation', choices=tuple(RELEASES))
    parser.add_argument('--build-user')
    parser.add_argument('--summary', action='store_true')
    parser.add_argument('--panel-lock', action='store_true')
    parser.add_argument('--managed-local', action='store_true')
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--remove', action='store_true')
    parser.add_argument('--replace', action='store_true')
    parser.add_argument('--rollback', action='store_true')
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--node-lock', action='store_true')
    args = parser.parse_args()
    if sum((args.node_lock,args.panel_lock,args.managed_local)) > 1:
        parser.error('Select one maintenance mode.')
    if args.action == 'status':
        inventory = capabilities()
        if args.summary:
            print('WireGuard: '+('Tools detected' if inventory['wireguard']['tools_present'] else 'Tools not detected'))
            awg = inventory['amneziawg']
            print('AmneziaWG: '+('AWG '+awg['prepared_generation']+' prepared' if awg['prepared_generation'] else 'External runtime detected' if awg['system_tools_present'] else 'Not prepared'))
        else:
            print(json.dumps(inventory, indent=2))
        return
    if (args.replace or args.rollback) and (args.action != 'web-run' or sum((args.replace,args.rollback,args.verify,args.remove)) != 1):
        parser.error('Replacement is available only through local managed maintenance.')
    if args.candidate is not None and args.action != 'verify-isolated':
        parser.error('Candidate is available only for isolated verification.')
    if args.remove and (args.action not in ('web-run','node-web-run') or args.verify):
        parser.error('Removal is available only through the managed maintenance job.')
    if not args.generation:
        parser.error('prepare requires --generation')
    try:
        if args.action in ('web-run','node-web-run'):
            run_web(args.generation,node=args.action=='node-web-run',verify=args.verify,remove=args.remove,replace=args.replace,rollback=args.rollback)
        elif args.action == 'verify-isolated':
            verify_isolated(args.generation,args.candidate)
        elif args.node_lock or args.managed_local:
            if str(PANEL_ROOT) not in sys.path:
                sys.path.insert(0,str(PANEL_ROOT))
            result = enqueue(args.generation,node=args.node_lock,verify=args.verify)
            print(result['job']['message'],flush=True)
            print(result['journal'],flush=True)
        elif args.panel_lock:
            from scripts import deployment, startup_upgrade as startup, postgres_restore
            with deployment.deployment_lock(PANEL_ROOT):
                if startup.active_maintenance() or startup.manual_migration_running() or postgres_restore.active() or postgres_restore.blocked() or job_active():
                    raise RuntimeError('Another maintenance operation is active or needs review.')
                build_runtime(args.generation, args.build_user)
        else:
            build_runtime(args.generation, args.build_user)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, 'Preparation stopped: '+str(exc)+'\n')


if __name__ == '__main__':
    main()
