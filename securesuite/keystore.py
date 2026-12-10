"""Password-encrypted local key storage."""

import hmac
import json
import os
import re
import threading

from . import interfaces as api
from .common import AuthError, CryptoError, SALT_LEN, b64d, b64e

_LOCK = threading.Lock()
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_USERNAME = re.compile(r"^[A-Za-z0-9_]{3,32}$")


def _keystore_path(username: str) -> str:
    """Create and return the path to a user's keystore.

    Raises:
        AuthError: If username is invalid.
        OSError: If the keystore directory cannot be created.
    """
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise AuthError("invalid username")
    data_dir = os.environ.get("SUITE_DATA_DIR", "data")
    directory = os.path.join(data_dir, "keystores")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return os.path.join(directory, f"{username}.json")


def _read_entries(path: str) -> dict:
    """Read a JSON keystore, returning an empty mapping when absent.

    Raises:
        CryptoError: If the stored JSON is malformed.
        OSError: If an existing keystore cannot be read.
    """
    try:
        with open(path, "r", encoding="utf-8") as source:
            entries = json.load(source)
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CryptoError("keystore file is invalid") from exc
    if not isinstance(entries, dict):
        raise CryptoError("keystore file is invalid")
    return entries


def _atomic_write(path: str, content: str) -> None:
    """Atomically replace a keystore file and restrict its permissions.

    Raises:
        OSError: If the temporary file cannot be written or replaced.
    """
    temporary = path + ".tmp"
    try:
        with open(temporary, "w", encoding="utf-8") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def keystore_save(username: str, password: str, name: str, key: bytes) -> None:
    """Encrypt and atomically store a named key using a password-derived key.

    Raises:
        AuthError: If the username, password, or key name is invalid.
        CryptoError: If key derivation or encryption fails.
        OSError: If the keystore cannot be written.
    """
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise AuthError("invalid key name")
    if not isinstance(password, str) or not isinstance(key, bytes):
        raise AuthError("invalid keystore input")
    salt = os.urandom(SALT_LEN)
    derived_key = api.derive_key(password, salt)
    aad = f"{username}:{name}".encode("utf-8")
    blob = api.aes_encrypt(derived_key, key, aad=aad)
    check = api.sha256(derived_key + b"verify")
    entry = {
        "salt": b64e(salt),
        "check": b64e(check),
        "blob": b64e(blob),
    }

    path = _keystore_path(username)
    with _LOCK:
        entries = _read_entries(path)
        entries[name] = entry
        _atomic_write(path, json.dumps(entries, sort_keys=True))


def keystore_load(username: str, password: str, name: str) -> bytes:
    """Load a key from the keystore.

    Raises:
        KeyError: If the named key does not exist.
        AuthError: If the username, name, or password is invalid.
        CryptoError: If the stored keystore entry is malformed.
        IntegrityError: If the encrypted key was tampered with.
        OSError: If the keystore cannot be read.
    """
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise AuthError("invalid key name")
    path = _keystore_path(username)
    with _LOCK:
        entries = _read_entries(path)
        entry = entries.get(name)
    if entry is None:
        raise KeyError(name)
    try:
        salt = b64d(entry["salt"])
        check = b64d(entry["check"])
        blob = b64d(entry["blob"])
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise CryptoError("keystore entry is invalid") from exc
    if len(salt) != SALT_LEN:
        raise CryptoError("keystore entry has an invalid salt")

    derived_key = api.derive_key(password, salt)
    expected_check = api.sha256(derived_key + b"verify")
    if not hmac.compare_digest(expected_check, check):
        raise AuthError("wrong password")
    aad = f"{username}:{name}".encode("utf-8")
    return api.aes_decrypt(derived_key, blob, aad=aad)