import json
import os
import re
import threading

from . import interfaces as api
from .common import CryptoError, UntrustedKeyError
from .keystore import _atomic_write, check_username

_LOCK = threading.Lock()
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


def _path(me: str) -> str:
    check_username(me)
    directory = os.path.join(os.environ.get("SUITE_DATA_DIR", "data"), "known_keys")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return os.path.join(directory, f"{me}.json")


def contacts(me: str) -> dict[str, str]:
    try:
        with open(_path(me), "r", encoding="utf-8") as source:
            pins = json.load(source)
    except FileNotFoundError:
        return {}
    except ValueError as exc:
        raise CryptoError("known-keys file is invalid") from exc
    if not isinstance(pins, dict):
        raise CryptoError("known-keys file is invalid")
    return pins


def pin(me: str, contact: str, fingerprint: str) -> None:
    check_username(contact)
    fingerprint = fingerprint.lower()
    if not _FINGERPRINT.fullmatch(fingerprint):
        raise ValueError("fingerprint must be 64 hexadecimal characters")
    with _LOCK:
        pins = contacts(me)
        pins[contact] = fingerprint
        _atomic_write(_path(me), json.dumps(pins, sort_keys=True))


def check(me: str, contact: str, keys: list[bytes], notify) -> None:
    fingerprints = [api.fingerprint(key) for key in keys]
    current = fingerprints[-1]
    pinned = contacts(me).get(contact)
    if pinned == current:
        return
    if pinned is None:
        pin(me, contact, current)
        notify(f"First contact with {contact}. Confirm this key fingerprint with them: {current}")
    elif pinned in fingerprints:
        pin(me, contact, current)
        notify(f"{contact} rotated their key, signed by the key you trusted. New fingerprint: {current}")
    else:
        raise UntrustedKeyError(
            f"the key for {contact} changed and is not signed by the key you trusted "
            f"(trusted {pinned}, received {current}); confirm the new fingerprint with "
            f"{contact}, then run 'keys trust'"
        )
