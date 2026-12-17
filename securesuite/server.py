import logging
import os
import re
import socket
import threading

from Crypto.PublicKey import RSA

from . import inbox, interfaces as api
from .common import AuthError, CryptoError, IntegrityError, MAX_UPLOAD_SIZE, b64d, b64e

logger = logging.getLogger(__name__)
_FILENAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_MAX_ID = 2**63 - 1  # largest SQLite integer
_STORAGE_KEY_LOCK = threading.Lock()


def _data_dir() -> str:
    return os.environ.get("SUITE_DATA_DIR", "data")


def _atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    temporary = path + ".tmp"
    try:
        with open(temporary, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, mode)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _identity_paths() -> tuple[str, str]:
    return (
        os.path.join(_data_dir(), "server_priv.pem"),
        os.path.join(_data_dir(), "server_pub.pem"),
    )


def identity_exists() -> bool:
    return any(os.path.exists(path) for path in _identity_paths())


def _encrypt_private_key(private_pem: bytes, password: str) -> bytes:
    return RSA.import_key(private_pem).export_key(
        passphrase=password, pkcs=8, protection="scryptAndAES256-CBC"
    )


def load_or_create_server_identity() -> tuple[bytes, bytes]:
    os.makedirs(_data_dir(), mode=0o700, exist_ok=True)
    _storage_key()  # same password, so reject a wrong one before writing anything
    password = _storage_password()
    private_path, public_path = _identity_paths()

    if not identity_exists():
        private_pem, public_pem = api.generate_keypair()
        _atomic_write(private_path, _encrypt_private_key(private_pem, password), 0o600)
        _atomic_write(public_path, public_pem, 0o644)
        return private_pem, public_pem

    if not (os.path.exists(private_path) and os.path.exists(public_path)):
        raise CryptoError("server identity is incomplete; restore both key files")
    with open(private_path, "rb") as source:
        stored_pem = source.read()
    with open(public_path, "rb") as source:
        public_pem = source.read()
    encrypted = b"ENCRYPTED" in stored_pem
    try:
        private_key = RSA.import_key(stored_pem, passphrase=password if encrypted else None)
        public_key = RSA.import_key(public_pem)
    except (ValueError, TypeError, IndexError) as exc:
        if encrypted:
            raise AuthError(
                "cannot unlock the server key: wrong SUITE_STORAGE_PASSWORD or damaged file"
            ) from exc
        raise CryptoError("server identity files are invalid") from exc
    if not private_key.has_private() or public_key.has_private():
        raise CryptoError("server identity files have invalid key types")
    private_pem = private_key.export_key()
    if api.fingerprint(api.public_from_private(private_pem)) != api.fingerprint(public_pem):
        raise CryptoError("server public and private keys do not match")
    if not encrypted:
        _atomic_write(private_path, _encrypt_private_key(private_pem, password), 0o600)
        logger.warning("encrypted the server private key, which was stored in plaintext")
    return private_pem, public_pem


def create_listener(host: str = "127.0.0.1", port: int = 5000) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((host, port))
        listener.listen()
    except OSError:
        listener.close()
        raise
    return listener


def _required_text(message: dict, field: str) -> str:
    value = message.get(field)
    if not isinstance(value, str) or not value:
        raise CryptoError(f"missing or invalid {field}")
    return value


def _required_id(message: dict, field: str) -> int:
    value = message.get(field)
    if type(value) is not int or not 0 <= value <= _MAX_ID:
        raise CryptoError(f"missing or invalid {field}")
    return value


def _storage_password() -> str:
    password = os.environ.get("SUITE_STORAGE_PASSWORD")
    if not password:
        raise AuthError("set SUITE_STORAGE_PASSWORD to protect the server's keys")
    return password


def _storage_key() -> bytes:
    password = _storage_password()
    with _STORAGE_KEY_LOCK:
        try:
            return api.keystore_load("server", password, "storage_key")
        except KeyError:
            key = api.random_key()
            api.keystore_save("server", password, "storage_key", key)
            return key


def _files_directory(username: str) -> str:
    return os.path.join(_data_dir(), "files", username)


def _upload_path(username: str, name: str) -> str:
    if not _FILENAME.fullmatch(name) or name in {".", ".."}:
        raise CryptoError("invalid file name")
    return os.path.join(_files_directory(username), name + ".enc")


def _load_upload(username: str, name: str) -> bytes:
    try:
        with open(_upload_path(username, name), "rb") as source:
            encrypted = source.read()
    except FileNotFoundError as exc:
        raise CryptoError("no such file") from exc
    aad = f"{username}:{name}".encode("utf-8")
    return api.aes_decrypt(_storage_key(), encrypted, aad=aad)


def _list_uploads(username: str) -> list[str]:
    try:
        entries = os.listdir(_files_directory(username))
    except FileNotFoundError:
        return []
    return sorted(entry[:-len(".enc")] for entry in entries if entry.endswith(".enc"))


def _store_upload(username: str, name: str, encoded_data: str) -> None:
    path = _upload_path(username, name)
    try:
        data = b64d(encoded_data)
    except (AttributeError, UnicodeError, ValueError) as exc:
        raise CryptoError("invalid file data") from exc
    if len(data) > MAX_UPLOAD_SIZE:
        raise CryptoError("file is too large")

    key = _storage_key()
    aad = f"{username}:{name}".encode("utf-8")
    encrypted = api.aes_encrypt(key, data, aad=aad)
    _atomic_write(path, encrypted)


def _dispatch(channel, message: dict) -> None:
    if not isinstance(message, dict):
        raise CryptoError("request must be an object")
    message_type = message.get("type")
    if message_type == api.MSG_REGISTER:
        username = _required_text(message, "username")
        password = _required_text(message, "password")
        public_pem = b64d(_required_text(message, "public_pem"))
        api.register(username, password, public_pem)
        channel.send({"type": api.MSG_OK})
        return

    if message_type == api.MSG_LOGIN:
        username = _required_text(message, "username")
        password = _required_text(message, "password")
        token = api.login(username, password)
        channel.send({"type": api.MSG_OK, "token": token})
        return

    token = _required_text(message, "token")
    username = api.check_token(token)
    if username is None:
        raise AuthError("invalid or expired token")

    if message_type == api.MSG_GET_PUBKEY:
        public_pem, rotations = api.get_key_chain(_required_text(message, "username"))
        channel.send({
            "type": api.MSG_OK,
            "public_pem": b64e(public_pem),
            "rotations": [
                {"old_pem": b64e(old_pem), "old_sig": b64e(old_sig), "new_sig": b64e(new_sig)}
                for old_pem, old_sig, new_sig in rotations
            ],
        })
    elif message_type == api.MSG_ROTATE_KEY:
        api.rotate_public_key(
            username,
            b64d(_required_text(message, "public_pem")),
            b64d(_required_text(message, "old_sig")),
            b64d(_required_text(message, "new_sig")),
        )
        channel.send({"type": api.MSG_OK})
    elif message_type == api.MSG_CHANGE_PASSWORD:
        api.change_password(
            username,
            _required_text(message, "old_password"),
            _required_text(message, "new_password"),
            token,
        )
        channel.send({"type": api.MSG_OK})
    elif message_type == api.MSG_SEND:
        recipient = _required_text(message, "to")
        api.get_public_key(recipient)
        envelope = message.get("env")
        if not isinstance(envelope, dict):
            raise CryptoError("invalid encrypted envelope")
        inbox.store(username, recipient, envelope)
        channel.send({"type": api.MSG_OK})
    elif message_type == api.MSG_FETCH:
        messages = inbox.page(username, _required_id(message, "after"))
        channel.send({"type": api.MSG_OK, "messages": messages})
    elif message_type == api.MSG_ACK:
        ids = message.get("ids")
        if not isinstance(ids, list) or not all(
            type(value) is int and 0 <= value <= _MAX_ID for value in ids
        ):
            raise CryptoError("missing or invalid ids")
        inbox.acknowledge(username, ids)
        channel.send({"type": api.MSG_OK})
    elif message_type == api.MSG_UPLOAD:
        filename = _required_text(message, "name")
        encoded = message.get("data")
        if not isinstance(encoded, str):  # an empty file is valid
            raise CryptoError("missing or invalid data")
        _store_upload(username, filename, encoded)
        channel.send({"type": api.MSG_OK})
    elif message_type == api.MSG_DOWNLOAD:
        data = _load_upload(username, _required_text(message, "name"))
        channel.send({"type": api.MSG_OK, "data": b64e(data)})
    elif message_type == api.MSG_LIST_FILES:
        channel.send({"type": api.MSG_OK, "names": _list_uploads(username)})
    else:
        raise CryptoError("unsupported request type")


def handle_client(conn: socket.socket, server_priv: bytes, server_pub: bytes) -> None:
    try:
        channel = api.server_handshake(conn, server_priv, server_pub)
        while True:
            try:
                message = channel.recv()
            except IntegrityError as exc:
                logger.warning("closing connection after integrity failure: %s", exc)
                break
            try:
                _dispatch(channel, message)
            except AuthError as exc:
                channel.send({
                    "type": api.MSG_ERROR,
                    "error": "AuthError",
                    "reason": str(exc),
                })
            except CryptoError as exc:
                channel.send({
                    "type": api.MSG_ERROR,
                    "error": exc.__class__.__name__,
                    "reason": str(exc),
                })
            except (KeyError, TypeError, ValueError) as exc:
                channel.send({
                    "type": api.MSG_ERROR,
                    "error": "CryptoError",
                    "reason": f"invalid request: {exc}",
                })
    except (ConnectionError, OSError, TimeoutError, CryptoError) as exc:
        logger.info("client connection closed: %s", exc)
    finally:
        conn.close()


def serve_forever(
    listener: socket.socket,
    stop_event: threading.Event | None = None,
    identity: tuple[bytes, bytes] | None = None,
) -> None:
    server_priv, server_pub = identity or load_or_create_server_identity()
    logger.info("server fingerprint: %s", api.fingerprint(server_pub))
    listener.settimeout(0.5)
    while stop_event is None or not stop_event.is_set():
        try:
            conn, _address = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            if stop_event is not None and stop_event.is_set():
                return
            raise
        thread = threading.Thread(
            target=handle_client,
            args=(conn, server_priv, server_pub),
            daemon=True,
        )
        thread.start()


def serve(host: str = "127.0.0.1", port: int = 5000) -> None:
    listener = create_listener(host, port)
    try:
        identity = load_or_create_server_identity()
        address = listener.getsockname()
        logger.info("listening on %s:%s", address[0], address[1])
        print(f"Server fingerprint: {api.fingerprint(identity[1])}", flush=True)
        serve_forever(listener, identity=identity)
    finally:
        listener.close()