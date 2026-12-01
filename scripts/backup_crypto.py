import argparse
import getpass
import os
from pathlib import Path
import shutil
import sys
import zipfile

from panel_core.backup_encryption import encrypt, opened_backup, validate_password, BackupEncryptionError
from panel_core.backup_integrity import verify_archive


def main():
    parser = argparse.ArgumentParser(description='Encrypt or authenticate/decrypt a WGPanel backup offline.')
    parser.add_argument('action', choices=('encrypt', 'decrypt'))
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    created = False
    try:
        password = validate_password(getpass.getpass('Backup password: ').encode())
        if args.action == 'encrypt':
            if getpass.getpass('Confirm password: ').encode() != password:
                raise BackupEncryptionError('Passwords do not match.')
            with zipfile.ZipFile(args.source) as archive:
                verify_archive(archive)
        with opened_backup(args.source, lambda: password) as plain:
            if args.action == 'decrypt' and plain == args.source:
                raise BackupEncryptionError('The source is not an encrypted WGPanel backup.')
            if args.action == 'encrypt' and plain != args.source:
                raise BackupEncryptionError('The source is already encrypted.')
            if args.action == 'decrypt':
                with zipfile.ZipFile(plain) as archive:
                    verify_archive(archive)
            fd = os.open(args.destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(fd, 'wb') as target, plain.open('rb') as source:
                if args.action == 'encrypt':
                    encrypt(source, target, password)
                else:
                    shutil.copyfileobj(source, target)
                target.flush()
                os.fsync(target.fileno())
        print('Backup operation completed.')
        return 0
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        if created:
            args.destination.unlink(missing_ok=True)
        print(f'Backup operation failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
