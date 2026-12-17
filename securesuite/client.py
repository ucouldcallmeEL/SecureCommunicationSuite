import socket
from collections.abc import Callable

from . import interfaces as api, known_keys
from .channel import SOCKET_TIMEOUT_SECONDS, SecureChannel
from .common import (
    AuthError,
    CryptoError,
    IntegrityError,
    MAX_UPLOAD_SIZE,
    UntrustedKeyError,
    b64d,
    b64e,
)

KEY = "rsa_private"                  # keystore name of the current private key
NEXT_KEY = "rsa_private.next"        # a rotation that has not been confirmed yet
OLD_KEY_PREFIX = "rsa_private.old."  # retired keys, kept to read earlier messages


def _ignore(_text: str) -> None:
    pass


def connect(host: str, port: int, pinned_fp: str) -> SecureChannel:
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses.sort(key=lambda address: address[0] != socket.AF_INET)
    sock = None
    last_error = None
    for family, socktype, proto, _canonname, sockaddr in addresses:
        candidate = socket.socket(family, socktype, proto)
        candidate.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            candidate.connect(sockaddr)
        except OSError as exc:
            candidate.close()
            last_error = exc
            continue
        sock = candidate
        break
    if sock is None:
        if last_error is not None:
            raise last_error
        raise OSError(f"no addresses found for {host!r}")

    try:
        return api.client_handshake(sock, pinned_fp)
    except (OSError, CryptoError, ValueError):
        sock.close()
        raise


def _request(channel: SecureChannel, message: dict) -> dict:
    channel.send(message)
    response = channel.recv()
    if not isinstance(response, dict):
        raise IntegrityError("invalid server response")
    if response.get("type") == api.MSG_ERROR:
        error = response.get("error")
        reason = response.get("reason", "request failed")
        if error == "AuthError":
            raise AuthError(reason)
        if error == "IntegrityError":
            raise IntegrityError(reason)
        raise CryptoError(reason)
    if response.get("type") != api.MSG_OK:
        raise IntegrityError("unexpected server response")
    return response


def register(channel: SecureChannel, username: str, password: str) -> None:
    private_pem, public_pem = api.generate_keypair()
    _request(channel, {
        "type": api.MSG_REGISTER,
        "username": username,
        "password": password,
        "public_pem": b64e(public_pem),
    })
    api.keystore_save(username, password, KEY, private_pem)


def login(channel: SecureChannel, username: str, password: str) -> str:
    response = _request(channel, {
        "type": api.MSG_LOGIN,
        "username": username,
        "password": password,
    })
    token = response.get("token")
    if not isinstance(token, str):
        raise IntegrityError("server omitted the session token")
    return token


def _get_public_keys(channel: SecureChannel, token: str, username: str) -> list[bytes]:
    response = _request(channel, {
        "type": api.MSG_GET_PUBKEY,
        "token": token,
        "username": username,
    })
    try:
        keys = [b64d(link["old_pem"]) for link in response["rotations"]]
        keys.append(b64d(response["public_pem"]))
        signatures = [
            (b64d(link["old_sig"]), b64d(link["new_sig"])) for link in response["rotations"]
        ]
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise IntegrityError("server returned an invalid public key") from exc
    for old_pub, new_pub, (old_sig, new_sig) in zip(keys, keys[1:], signatures):
        if not api.verify_rotation(username, old_pub, new_pub, old_sig, new_sig):
            raise UntrustedKeyError(f"the key history for {username} has an invalid signature")
    return keys


def _trusted_keys(
    channel: SecureChannel, token: str, me: str, contact: str, notify: Callable[[str], None]
) -> list[bytes]:
    keys = _get_public_keys(channel, token, contact)
    known_keys.check(me, contact, keys, notify)
    return keys


def _promote_next_key(me: str, password: str) -> None:
    current = api.keystore_load(me, password, KEY)
    replacement = api.keystore_load(me, password, NEXT_KEY)
    if current != replacement:
        retired = api.fingerprint(api.public_from_private(current))[:16]
        api.keystore_save(me, password, OLD_KEY_PREFIX + retired, current)
        api.keystore_save(me, password, KEY, replacement)
    api.keystore_delete(me, NEXT_KEY)


def _private_keys(channel: SecureChannel, token: str, me: str, password: str) -> list[bytes]:
    if NEXT_KEY in api.keystore_list(me):
        replacement = api.public_from_private(api.keystore_load(me, password, NEXT_KEY))
        if _get_public_keys(channel, token, me)[-1] == replacement:
            _promote_next_key(me, password)
    retired = [name for name in api.keystore_list(me) if name.startswith(OLD_KEY_PREFIX)]
    return [api.keystore_load(me, password, name) for name in [KEY, *retired]]


def send_message(
    channel: SecureChannel,
    token: str,
    me: str,
    password: str,
    to: str,
    text: str,
    notify: Callable[[str], None] = _ignore,
) -> None:
    private_pem = _private_keys(channel, token, me, password)[0]
    recipient_pub = _trusted_keys(channel, token, me, to, notify)[-1]
    envelope = api.hybrid_encrypt(recipient_pub, private_pem, text.encode("utf-8"))
    _request(channel, {
        "type": api.MSG_SEND,
        "token": token,
        "to": to,
        "env": envelope,
    })


def _open_envelope(private_keys: list[bytes], sender_keys: list[bytes], envelope) -> bytes:
    for sender_pub in reversed(sender_keys):
        for private_pem in private_keys:
            try:
                return api.hybrid_decrypt(private_pem, sender_pub, envelope)
            except CryptoError:
                continue
    raise IntegrityError("message could not be verified")


def fetch(
    channel: SecureChannel,
    token: str,
    me: str,
    password: str,
    notify: Callable[[str], None] = _ignore,
) -> list[dict]:
    private_keys = _private_keys(channel, token, me, password)
    sender_keys: dict[str, list[bytes] | None] = {}  # None: not trusted
    result: list[dict] = []
    last_id = 0
    while True:
        response = _request(channel, {"type": api.MSG_FETCH, "token": token, "after": last_id})
        messages = response.get("messages")
        if not isinstance(messages, list):
            raise IntegrityError("server returned an invalid inbox")
        if not messages:
            return result
        for item in messages:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("from"), str)
                or type(item.get("id")) is not int
                or item["id"] <= last_id
            ):
                raise IntegrityError("server returned an invalid inbox item")
            last_id, sender = item["id"], item["from"]
            if sender not in sender_keys:
                try:
                    sender_keys[sender] = _trusted_keys(channel, token, me, sender, notify)
                except UntrustedKeyError as exc:
                    notify(str(exc))
                    sender_keys[sender] = None
            entry = {"id": last_id, "from": sender, "verified": False, "sha256": None}
            if sender_keys[sender] is None:
                entry.update(text="UNTRUSTED KEY", problem="untrusted key")
            else:
                try:
                    plaintext = _open_envelope(
                        private_keys, sender_keys[sender], item.get("env")
                    )
                    entry.update(
                        text=plaintext.decode("utf-8"),
                        problem=None,
                        verified=True,
                        sha256=api.sha256(plaintext).hex(),
                    )
                except (CryptoError, UnicodeDecodeError):
                    entry.update(text="TAMPERED", problem="tampered")
            result.append(entry)


def acknowledge(channel: SecureChannel, token: str, ids: list[int]) -> None:
    if ids:
        _request(channel, {"type": api.MSG_ACK, "token": token, "ids": ids})


def rotate_key(channel: SecureChannel, token: str, me: str, password: str) -> str:
    current = _private_keys(channel, token, me, password)[0]
    private_pem, public_pem = api.generate_keypair()
    old_sig, new_sig = api.sign_rotation(me, current, private_pem)
    api.keystore_save(me, password, NEXT_KEY, private_pem)
    try:
        _request(channel, {
            "type": api.MSG_ROTATE_KEY,
            "token": token,
            "public_pem": b64e(public_pem),
            "old_sig": b64e(old_sig),
            "new_sig": b64e(new_sig),
        })
    except IntegrityError:  # unreadable reply: the server may have accepted the key
        raise
    except (AuthError, CryptoError):  # definite refusal
        api.keystore_delete(me, NEXT_KEY)
        raise
    _promote_next_key(me, password)
    return api.fingerprint(public_pem)


def change_password(channel: SecureChannel, token: str, me: str, old: str, new: str) -> None:
    api.keystore_load(me, old, KEY)  # both must use the old password before we start
    _request(channel, {
        "type": api.MSG_CHANGE_PASSWORD,
        "token": token,
        "old_password": old,
        "new_password": new,
    })
    try:
        api.keystore_change_password(me, old, new)
    except (AuthError, CryptoError, OSError) as exc:
        raise CryptoError(
            "the account password changed but the local keystore still uses the old one; "
            f"run 'keys passwd --local-only' ({exc})"
        ) from exc


def upload(channel: SecureChannel, token: str, name: str, data: bytes) -> None:
    if len(data) > MAX_UPLOAD_SIZE:
        raise CryptoError("file is too large")
    _request(channel, {"type": api.MSG_UPLOAD, "token": token, "name": name, "data": b64e(data)})


def download(channel: SecureChannel, token: str, name: str) -> bytes:
    response = _request(channel, {"type": api.MSG_DOWNLOAD, "token": token, "name": name})
    try:
        return b64d(response["data"])
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise IntegrityError("server returned invalid file data") from exc


def list_files(channel: SecureChannel, token: str) -> list[str]:
    names = _request(channel, {"type": api.MSG_LIST_FILES, "token": token}).get("names")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise IntegrityError("server returned an invalid file list")
    return names
