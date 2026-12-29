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


def password_file():
    
    
    if os.environ.get('WG_CONTAINER_ROLE') in ('panel', 'reseller-worker', 'bot'):
        return Path('/app/instance/backup-password')
    return PASSWORD_FILE
MEMBER = 'wgpanel-encrypted-v1.bin'
MAGIC = b'WGPBACK1'
HEADER_SIZE = len(MAGIC) + 16 + 12
TAG_SIZE = 16
MAX_PLAINTEXT = MAX_TOTAL - 1024


class BackupEncryptionError(ValueError):
    pass


def configured_password(path=None):
    from panel_core.backup_storage import open_file
    path = Path(path or password_file())
    try:
        with open_file(path, private=True, limit=1026) as source:
            password = source.read(1027).rstrip(b'\r\n')
    except FileNotFoundError:
        if os.environ.get("WG_BACKUP_ENCRYPTION_REQUIRED") == "1" or os.environ.get("WG_FIELD_ENCRYPTION_KEY"):
            raise BackupEncryptionError("Required backup password file is missing.") from None
        return None
    except (OSError, ValueError) as exc:
        raise BackupEncryptionError('Backup password file or its parent directory is unsafe or unavailable.') from exc
    return validate_password(password)


def validate_password(password):
    if not isinstance(password, bytes) or not 16 <= len(password) <= 1024:
        raise BackupEncryptionError('Use a backup password of 16 to 1024 bytes.')
    return password


def initialize_password(password, path=None):
    from panel_core.backup_storage import atomic_write
    password = validate_password(password)
    if b'\r' in password or b'\n' in password or b'\x00' in password:
        raise BackupEncryptionError('Backup passwords cannot contain line breaks or NUL characters.')
    try:
        atomic_write(Path(path or password_file()), io.BytesIO(password+b'\n'), limit=1026, exclusive=True)
    except FileExistsError:
        raise BackupEncryptionError('A backup password already exists. It will not be overwritten.') from None
    except (OSError, ValueError) as exc:
        raise BackupEncryptionError('Could not securely initialize the backup password. Check server permissions.') from exc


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
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_TOTAL:
            raise BackupEncryptionError('Invalid backup file type or size.')
        with zipfile.ZipFile(source) as archive:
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
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                staging.unlink(missing_ok=True)
        return True
