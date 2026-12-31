#!/usr/bin/env python3
"""Build a normalized source ZIP. This does not sign a release."""
import argparse
import os
import stat
import zipfile
from pathlib import Path
try:
    from scripts.deployment import protected, source_file_mode
    from scripts.upgrade_contract import load_contract
    from scripts.bridge_release_contract import validate_bridge_source
except ModuleNotFoundError:
    from deployment import protected, source_file_mode
    from upgrade_contract import load_contract
    from bridge_release_contract import validate_bridge_source

EXTRA_BLOCKED = {'.vscode', '.idea', '.DS_Store', 'logs', 'my-notes', '.serena'}
SECRET_SUFFIXES = ('.crt', '.csr', '.pfx', '.der', '.out', '.sql', '.dump', '.p7b', '.p7c')


def build(root, output, *, legacy_bridge=False):
    root = Path(root).resolve()
    output = Path(output).absolute()
    if root in output.parents or output.exists() or output.is_symlink():
        raise ValueError('Choose a new ZIP outside the source tree.')
    if not all((root/name).is_file() for name in ('VERSION','app.py','wg.py','requirements.txt')):
        raise ValueError('Not a full controller source tree.')
    if legacy_bridge: validate_bridge_source(root)
    else: load_contract(root)
    entries = []
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)
        if not legacy_bridge and relative.as_posix() in ("scripts/build_update_bridge.py","scripts/bridge_autoupgrade_template.py"):
            continue
        if relative.parts[0] in ("tests", "examples"):
            continue
        if any(part.lower() == "docs" or part.lower().endswith(".md") or part.lower().startswith("readme") for part in relative.parts):
            continue
        if any(protected(part) or part in EXTRA_BLOCKED or part.lower().endswith(SECRET_SUFFIXES) for part in relative.parts):
            raise ValueError('Protected or development entry in source tree: '+str(relative))
        st = path.lstat()
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
            raise ValueError('Unexpected link or special entry: '+str(relative))
        if st.st_mode & 0o7000:
            raise ValueError('Special file mode: '+str(relative))
        entries.append((path, relative, st))
    try:
        with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for path, relative, st in [(root, Path('.'), root.stat())]+entries:
                directory = stat.S_ISDIR(st.st_mode)
                name = root.name + ('/'+relative.as_posix() if relative != Path('.') else '')
                if directory:
                    name += '/'
                info = zipfile.ZipInfo(name, date_time=(2026, 12, 14, 0, 0, 0))
                info.create_system = 3
                mode = (stat.S_IFDIR | 0o755) if directory else (stat.S_IFREG | source_file_mode(path, st.st_mode))
                info.external_attr = mode << 16 | (0x10 if directory else 0)
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, b'' if directory else path.read_bytes())
        with zipfile.ZipFile(output) as archive:
            if archive.testzip() is not None:
                raise RuntimeError('ZIP integrity check failed.')
            if any((item.external_attr >> 16) & 0o7022 for item in archive.infolist()):
                raise RuntimeError('Unsafe archive mode.')
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--legacy-bridge', action='store_true', help='Build only the exact reviewed v4.0.1 bridge')
    args = parser.parse_args()
    try:
        print('Normalized source entries:', build(args.root, args.output, legacy_bridge=args.legacy_bridge))
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, str(exc)+'\n')


if __name__ == '__main__':
    main()
