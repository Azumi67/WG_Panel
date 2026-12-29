import argparse
import os
import json
import re
import tempfile
from pathlib import Path

from scripts import deployment, signed_release

REPO = 'Azumi67/WG_Panel'
REQUIRED = ('VERSION', 'agent/node.py', 'agent/node_agent.py', 'agent/protocols.py',
            'agent/requirements.txt', 'scripts/signed_release.py', 'scripts/deployment.py')


def require_trusted_parent(parent):
    import stat
    for directory in (parent, *parent.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('Choose an existing, root-owned installation parent without writable or symbolic-link ancestors.')


def install_source(bootstrap, destination, archive=None, target='latest', *, scope='node'):
    if scope not in ('node', 'panel'):
        raise ValueError('Invalid installation role.')
    destination = Path(os.path.abspath(os.path.expanduser(str(destination))))
    require_trusted_parent(destination.parent)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('Installation destination must not exist.')
    with tempfile.TemporaryDirectory(prefix='.wg-node-install-', dir=destination.parent) as temp:
        work = Path(temp)
        staged = work/'release.zip'
        data = signed_release.stage_archive(bootstrap, REPO, target, staged, archive)
        extracted = deployment.extract_zip(staged, work/'source')
        source = extracted
        if not (source/'VERSION').is_file():
            roots = list(extracted.iterdir())
            if len(roots) != 1 or not roots[0].is_dir():
                raise RuntimeError('Invalid release layout.')
            source = roots[0]
        if (source/'UPGRADE-BRIDGE.json').is_file() and target=='latest' and archive is None:
            bridge=json.loads((source/'UPGRADE-BRIDGE.json').read_text())
            tag=bridge.get('target','')
            if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',tag) or signed_release.version_tuple(tag[1:])<=signed_release.version_tuple(data['version']):
                raise RuntimeError('Invalid authenticated bridge target.')
            staged=work/'target.zip'
            data=signed_release.stage_archive(bootstrap,REPO,tag,staged)
            source=deployment.extract_zip(staged,work/'target')
            if not (source/'VERSION').is_file():
                roots=list(source.iterdir())
                if len(roots)!=1 or not roots[0].is_dir(): raise RuntimeError('Invalid target release layout.')
                source=roots[0]
        if any(not (source/name).is_file() for name in REQUIRED):
            raise RuntimeError('Signed archive is missing required node files.')
        if (source/'VERSION').read_text().strip().lstrip('vV') != data['version']:
            raise RuntimeError('Signed release version does not match the archive.')
        if any(deployment.protected(path.name) for path in source.rglob('*')):
            raise RuntimeError('Release contains protected runtime state or private files.')
        deployment.validate_source(source, scope)
        if scope == 'panel' and any(not (source/name).is_file() for name in ('wg.py','requirements.txt','requirements-postgres.txt')):
            raise RuntimeError('Incomplete controller release.')
        signed_release.record_floor(source, data)
        source.chmod(0o700)
        destination.mkdir(mode=0o700)
        try:
            source.rename(destination)
        except BaseException:
            destination.rmdir()
            raise
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return data


def main():
    parser = argparse.ArgumentParser(description='Install authenticated WGPanel source; never starts services.')
    parser.add_argument('destination', type=Path)
    parser.add_argument('--archive', type=Path, help='Local release ZIP with signed manifest and signature sidecars')
    parser.add_argument('--target', default='latest')
    parser.add_argument('--scope', choices=('panel','node'), default='node')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run the reviewed bootstrap as root.')
    result = install_source(Path(__file__).resolve().parents[1], args.destination, args.archive, args.target, scope=args.scope)
    print('Verified and installed source: ' + result['tag'])


if __name__ == '__main__':
    main()
