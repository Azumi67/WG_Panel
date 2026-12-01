import io
import os
import stat
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from panel_core.backup_integrity import CHUNK, MAX_TOTAL

PASSWORD_FILE = Path('/etc/wgpanel/backup-password')
MEMBER = 'wgpanel-encrypted-v1.bin'
MAGIC = b'WGPBACK1'
HEADER_SIZE = len(MAGIC) + 16 + 12
TAG_SIZE = 16
MAX_PLAINTEXT = MAX_TOTAL - 1024


class BackupEncryptionError(ValueError):
    pass


def configured_password(path=None):
    path = Path(path or PASSWORD_FILE)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if os.environ.get("WG_BACKUP_ENCRYPTION_REQUIRED") == "1":
            raise BackupEncryptionError("Required backup password file is missing.") from None
        return None
    except OSError as exc:
        raise BackupEncryptionError('Backup password file is unavailable.') from exc
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid not in (0, os.geteuid()):
            raise BackupEncryptionError('Backup password file must be private and owned by root or the service user.')
        if info.st_size > 1026:
            raise BackupEncryptionError("Backup password file exceeds the size limit.")
        password = source.read(1027).rstrip(b'\r\n')
    return validate_password(password)


def validate_password(password):
    if not isinstance(password, bytes) or not 16 <= len(password) <= 1024:
        raise BackupEncryptionError('Use a backup password of 16 to 1024 bytes.')
    return password


def initialize_password(password, path=None):
    password = validate_password(password)
    if b'\r' in password or b'\n' in password or b'\x00' in password:
        raise BackupEncryptionError('Backup passwords cannot contain line breaks or NUL characters.')
    path = Path(path or PASSWORD_FILE)
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise BackupEncryptionError('The service cannot write the backup password directory. Ask the server administrator to configure it.') from exc
    temporary = '.backup-password-' + os.urandom(16).hex()
    created = False
    try:
        info = os.fstat(directory)
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise BackupEncryptionError('The backup password directory must be protected from other writers.')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        created = True
        with os.fdopen(fd, 'wb') as target:
            os.fchmod(target.fileno(), 0o600)
            target.write(password)
            target.flush()
            os.fsync(target.fileno())
        os.link(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        os.fsync(directory)
    except FileExistsError:
        raise BackupEncryptionError('A backup password already exists. It will not be overwritten.') from None
    except OSError as exc:
        raise BackupEncryptionError('Could not securely initialize the backup password. Check server permissions and current encryption status.') from exc
    finally:
        try:
            if created:
                os.unlink(temporary, dir_fd=directory)
        finally:
            os.close(directory)


def _key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(validate_password(password))


def _envelope_member(archive):
    entries = archive.infolist()
    matching = [entry for entry in entries if entry.filename == MEMBER]
    if not matching:
        return None
    info = matching[0]
    if (len(entries) != 1 or info.orig_filename != MEMBER or info.compress_type != zipfile.ZIP_STORED
            or info.flag_bits & 1 or info.file_size < HEADER_SIZE + TAG_SIZE
            or info.file_size > MAX_PLAINTEXT + HEADER_SIZE + TAG_SIZE
            or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)):
        raise BackupEncryptionError('Invalid encrypted backup envelope.')
    return info


def encrypted_bytes(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = _envelope_member(archive)
            if info is None:
                return False
            with archive.open(info) as source:
                return source.read(len(MAGIC)) == MAGIC
    except (OSError, ValueError, zipfile.BadZipFile):
        return False


def encrypt(source, destination, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    cipher = Cipher(algorithms.AES(_key(password, salt)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(header)
    total = 0
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_STORED) as archive:
        with archive.open(MEMBER, 'w', force_zip64=True) as target:
            target.write(header)
            while chunk := source.read(CHUNK):
                total += len(chunk)
                if total > MAX_PLAINTEXT:
                    raise BackupEncryptionError('Backup exceeds the encrypted archive size limit.')
                target.write(cipher.update(chunk))
            target.write(cipher.finalize())
            target.write(cipher.tag)


def authenticate_bytes(data, password):
    class Discard:
        def write(self, data):
            return len(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = _envelope_member(archive)
        if info is None:
            raise BackupEncryptionError('Backup encryption is required.')
        _decrypt(archive, info, Discard(), password)


def protect_bytes(data, password):
    if password is None:
        return data
    result = io.BytesIO()
    encrypt(io.BytesIO(data), result, password)
    return result.getvalue()


def _decrypt(archive, info, target, password):
    if password is None:
        raise BackupEncryptionError('Encrypted backup requires the original backup password file.')
    try:
        with archive.open(info) as source:
            header = source.read(HEADER_SIZE)
            if len(header) != HEADER_SIZE or not header.startswith(MAGIC):
                raise BackupEncryptionError('Unsupported encrypted backup format.')
            salt, nonce = header[len(MAGIC):len(MAGIC)+16], header[-12:]
            cipher = Cipher(algorithms.AES(_key(password, salt)), modes.GCM(nonce)).decryptor()
            cipher.authenticate_additional_data(header)
            remaining = info.file_size - HEADER_SIZE - TAG_SIZE
            while remaining:
                chunk = source.read(min(remaining, CHUNK))
                if not chunk:
                    raise BackupEncryptionError('Truncated encrypted backup.')
                remaining -= len(chunk)
                target.write(cipher.update(chunk))
            tag = source.read(TAG_SIZE)
            if len(tag) != TAG_SIZE or source.read(1):
                raise BackupEncryptionError('Invalid encrypted backup length.')
            target.write(cipher.finalize_with_tag(tag))
    except (InvalidTag, zipfile.BadZipFile, EOFError) as exc:
        raise BackupEncryptionError('Backup authentication failed. Check the password and archive integrity.') from exc


@contextmanager
def opened_backup(path, password_loader=configured_password):
    with zipfile.ZipFile(path) as archive:
        info = _envelope_member(archive)
        if info is None:
            yield Path(path)
            return
        with tempfile.TemporaryDirectory(prefix='wg-backup-') as directory:
            plain = Path(directory) / 'authenticated.zip'
            with plain.open('xb') as target:
                os.fchmod(target.fileno(), 0o600)
                _decrypt(archive, info, target, password_loader())
            if not zipfile.is_zipfile(plain):
                raise BackupEncryptionError('Authenticated payload is not a ZIP backup.')
            yield plain


def unwrap_upload(path):
    path = Path(path)
    with opened_backup(path) as plain:
        if plain == path:
            return False
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as target:
            staging = Path(target.name)
            try:
                with plain.open('rb') as source:
                    while chunk := source.read(CHUNK):
                        target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
                os.replace(staging, path)
            finally:
                staging.unlink(missing_ok=True)
        return True
