import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

try:
    from . import signed_release as release, deployment
    from .upgrade_contract import load_contract
    from .bridge_release_contract import validate_bridge_source
except ImportError:
    import signed_release as release
    import deployment
    from upgrade_contract import load_contract
    from bridge_release_contract import validate_bridge_source


def sign(archive, private_key, repo, version, revision, sequence, *, legacy_bridge=False):
    archive = Path(archive).resolve()
    private_key = Path(private_key).resolve()
    if archive.name != release.ARCHIVE or archive.stat().st_size > release.MAX_ARCHIVE:
        raise ValueError('Use the reviewed wgpanel-release.zip archive.')
    manifest_path = archive.parent / release.MANIFEST
    sig_path = archive.parent / release.SIGNATURE
    if manifest_path.exists() or sig_path.exists():
        raise ValueError('Release sidecars already exist; do not overwrite published releases.')
    if private_key.stat().st_mode & 0o077:
        raise ValueError('Signing key permissions must be private.')
    with tempfile.TemporaryDirectory(prefix='wg-release-sign-') as name:
        work = Path(name)
        stage = deployment.extract_zip(archive, work/'source')
        if not (stage/'VERSION').is_file():
            roots = list(stage.iterdir())
            if len(roots) != 1 or not roots[0].is_dir():
                raise ValueError('Invalid release layout.')
            stage = roots[0]
        if (stage/'VERSION').read_text().strip().lstrip('vV') != version:
            raise ValueError('Archive VERSION differs from selected version.')
        for path in stage.rglob('*'):
            if any(deployment.protected(part) for part in path.relative_to(stage).parts):
                raise ValueError('Release contains a protected runtime file or directory.')
        if legacy_bridge: validate_bridge_source(stage)
        else: load_contract(stage)
        for scope in ('panel','node'):
            deployment.validate_source(stage,scope)
        if not (stage/'scripts/signed_release.py').is_file():
            raise ValueError('Release lacks the update verifier.')
        digest = hashlib.sha256()
        size = 0
        with archive.open('rb') as stream:
            for chunk in iter(lambda:stream.read(1024*1024),b''):
                digest.update(chunk)
                size += len(chunk)
        data = dict(schema=1, repo=repo, tag='v'+version, version=version, revision=revision, sequence=sequence, archive=release.ARCHIVE, size=size, sha256=digest.hexdigest())
        raw = (json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode()
        release.validate_manifest(raw,repo,data['tag'])
        (work/'manifest').write_bytes(raw)
        key_info = subprocess.run([release.OPENSSL,'pkey','-in',str(private_key),'-pubout','-outform','DER'],stdout=subprocess.PIPE,check=True)
        if len(key_info.stdout)!=44 or not key_info.stdout.startswith(bytes.fromhex('302a300506032b6570032100')):
            raise ValueError('Signing key must be Ed25519.')
        subprocess.run([release.OPENSSL,'pkeyutl','-sign','-inkey',str(private_key),'-rawin','-in',str(work/'manifest'),'-out',str(work/'signature')],check=True)
        signature = (work/'signature').read_bytes()
        if len(signature)!=64:
            raise ValueError('Unexpected Ed25519 signature size.')
        release.verify_archive(archive,data)
        with manifest_path.open('xb') as stream:
            stream.write(raw)
        try:
            with sig_path.open('xb') as stream:
                stream.write(signature)
        except Exception:
            manifest_path.unlink(missing_ok=True)
            raise
    return data


def main():
    parser=argparse.ArgumentParser(description='Sign reviewed WGPanel release offline.')
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--private-key',type=Path,required=True)
    parser.add_argument('--repo',default='Azumi67/WG_Panel')
    parser.add_argument('--version',required=True)
    parser.add_argument('--revision',required=True)
    parser.add_argument('--sequence',type=int,required=True)
    parser.add_argument('--legacy-bridge',action='store_true',help='Sign only the exact reviewed v4.0.1 bridge')
    args=parser.parse_args()
    data=sign(args.archive,args.private_key,args.repo,args.version,args.revision,args.sequence,legacy_bridge=args.legacy_bridge)
    print(f'Signed {data["tag"]}, sequence {data["sequence"]}, SHA-256 {data["sha256"]}')


if __name__=='__main__':
    main()
