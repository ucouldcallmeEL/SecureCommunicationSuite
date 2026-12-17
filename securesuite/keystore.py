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


def check_username(username: str) -> None:
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise AuthError("invalid username")


def _keystore_path(username: str) -> str:
    check_username(username)
    data_dir = os.environ.get("SUITE_DATA_DIR", "data")
    directory = os.path.join(data_dir, "keystores")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return os.path.join(directory, f"{username}.json")


def _read_entries(path: str) -> dict:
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


def _encrypt_entry(username: str, password: str, name: str, key: bytes) -> dict:
    salt = os.urandom(SALT_LEN)
    derived_key = api.derive_key(password, salt)
    aad = f"{username}:{name}".encode("utf-8")
    return {
        "salt": b64e(salt),
        "check": b64e(api.sha256(derived_key + b"verify")),
        "blob": b64e(api.aes_encrypt(derived_key, key, aad=aad)),
    }


def _decrypt_entry(username: str, password: str, name: str, entry: dict) -> bytes:
    try:
        salt = b64d(entry["salt"])
        check = b64d(entry["check"])
        blob = b64d(entry["blob"])
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise CryptoError("keystore entry is invalid") from exc
    if len(salt) != SALT_LEN:
        raise CryptoError("keystore entry has an invalid salt")

    derived_key = api.derive_key(password, salt)
    if not hmac.compare_digest(api.sha256(derived_key + b"verify"), check):
        raise AuthError("wrong password")
    return api.aes_decrypt(derived_key, blob, aad=f"{username}:{name}".encode("utf-8"))


def keystore_save(username: str, password: str, name: str, key: bytes) -> None:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise AuthError("invalid key name")
    if not isinstance(password, str) or not isinstance(key, bytes):
        raise AuthError("invalid keystore input")
    path = _keystore_path(username)
    entry = _encrypt_entry(username, password, name, key)
    with _LOCK:
        entries = _read_entries(path)
        entries[name] = entry
        _atomic_write(path, json.dumps(entries, sort_keys=True))


def keystore_load(username: str, password: str, name: str) -> bytes:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise AuthError("invalid key name")
    with _LOCK:
        entry = _read_entries(_keystore_path(username)).get(name)
    if entry is None:
        raise KeyError(name)
    return _decrypt_entry(username, password, name, entry)


def keystore_list(username: str) -> list[str]:
    with _LOCK:
        return sorted(_read_entries(_keystore_path(username)))


def keystore_delete(username: str, name: str) -> None:
    path = _keystore_path(username)
    with _LOCK:
        entries = _read_entries(path)
        if entries.pop(name, None) is not None:
            _atomic_write(path, json.dumps(entries, sort_keys=True))


def keystore_change_password(username: str, old: str, new: str) -> None:
    path = _keystore_path(username)
    with _LOCK:
        entries = {
            name: _encrypt_entry(
                username, new, name, _decrypt_entry(username, old, name, entry)
            )
            for name, entry in _read_entries(path).items()
        }
        _atomic_write(path, json.dumps(entries, sort_keys=True))
