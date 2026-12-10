"""Threaded TCP server for registration, messaging, and encrypted uploads."""

import logging
import os
import queue
import re
import socket
import threading

from Crypto.PublicKey import RSA

from . import interfaces as api
from .common import AuthError, CryptoError, IntegrityError, b64d, b64e

logger = logging.getLogger(__name__)
MSG_FETCH = "FETCH"
MAX_UPLOAD_SIZE = 8 * 1024 * 1024
_FILENAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_INBOXES: dict[str, queue.Queue] = {}
_INBOX_LOCK = threading.Lock()
_STORAGE_KEY_LOCK = threading.Lock()


def _data_dir() -> str:
    """Return the configured data directory."""
    return os.environ.get("SUITE_DATA_DIR", "data")


def _atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes and apply the requested file mode.

    Raises:
        OSError: If the parent directory or destination cannot be written.
    """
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


def load_or_create_server_identity() -> tuple[bytes, bytes]:
    """Load the server RSA identity or create its protected PEM files.

    Raises:
        CryptoError: If existing identity files are incomplete, invalid, or mismatched.
        OSError: If identity files cannot be read or written.
    """
    data_dir = _data_dir()
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    private_path = os.path.join(data_dir, "server_priv.pem")
    public_path = os.path.join(data_dir, "server_pub.pem")
    private_exists = os.path.exists(private_path)
    public_exists = os.path.exists(public_path)

    if private_exists != public_exists:
        raise CryptoError("server identity is incomplete; restore both key files")
    if private_exists:
        with open(private_path, "rb") as source:
            private_pem = source.read()
        with open(public_path, "rb") as source:
            public_pem = source.read()
        try:
            private_key = RSA.import_key(private_pem)
            public_key = RSA.import_key(public_pem)
        except (ValueError, TypeError, IndexError) as exc:
            raise CryptoError("server identity files are invalid") from exc
        if not private_key.has_private() or public_key.has_private():
            raise CryptoError("server identity files have invalid key types")
        derived_public = private_key.publickey().export_key()
        if api.fingerprint(derived_public) != api.fingerprint(public_pem):
            raise CryptoError("server public and private keys do not match")
        os.chmod(private_path, 0o600)
        return private_pem, public_pem

    private_pem, public_pem = api.generate_keypair()
    _atomic_write(private_path, private_pem, 0o600)
    _atomic_write(public_path, public_pem, 0o644)
    return private_pem, public_pem


def create_listener(host: str = "127.0.0.1", port: int = 5000) -> socket.socket:
    """Create and bind a listening socket; port 0 requests an ephemeral port.

    Raises:
        OSError: If the socket cannot be bound or started.
    """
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
    """Return a required nonempty string from a request.

    Raises:
        CryptoError: If the field is missing or is not a nonempty string.
    """
    value = message.get(field)
    if not isinstance(value, str) or not value:
        raise CryptoError(f"missing or invalid {field}")
    return value


def _inbox(username: str) -> queue.Queue:
    """Return or create the bounded in-memory inbox for a user."""
    with _INBOX_LOCK:
        return _INBOXES.setdefault(username, queue.Queue(maxsize=256))


def _storage_key() -> bytes:
    """Load or create the server's encrypted-at-rest storage key.

    Raises:
        AuthError: If SUITE_STORAGE_PASSWORD is missing or incorrect.
        CryptoError: If key storage or encryption fails.
        OSError: If the keystore cannot be read or written.
    """
    password = os.environ.get("SUITE_STORAGE_PASSWORD")
    if not password:
        raise AuthError("set SUITE_STORAGE_PASSWORD before uploading files")
    with _STORAGE_KEY_LOCK:
        try:
            return api.keystore_load("server", password, "storage_key")
        except KeyError:
            key = api.random_key()
            api.keystore_save("server", password, "storage_key", key)
            return key


def _store_upload(username: str, name: str, encoded_data: str) -> None:
    """Authenticate and encrypt an uploaded file before storing it.

    Raises:
        CryptoError: If the filename, encoded data, or file size is invalid.
        AuthError: If the storage-key password is invalid or unavailable.
        OSError: If the encrypted file cannot be written.
    """
    if not _FILENAME.fullmatch(name) or name in {".", ".."}:
        raise CryptoError("invalid file name")
    try:
        data = b64d(encoded_data)
    except (AttributeError, UnicodeError, ValueError) as exc:
        raise CryptoError("invalid file data") from exc
    if len(data) > MAX_UPLOAD_SIZE:
        raise CryptoError("file is too large")

    key = _storage_key()
    aad = f"{username}:{name}".encode("utf-8")
    encrypted = api.aes_encrypt(key, data, aad=aad)
    directory = os.path.join(_data_dir(), "files", username)
    path = os.path.join(directory, name + ".enc")
    _atomic_write(path, encrypted)


def _dispatch(channel, message: dict) -> None:
    """Validate and execute one authenticated service request.

    Raises:
        AuthError: If credentials or session tokens are invalid.
        CryptoError: If the request is malformed or an operation fails.
        KeyError: If a required request field is missing.
    """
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
        public_pem = api.get_public_key(_required_text(message, "username"))
        channel.send({"type": api.MSG_OK, "public_pem": b64e(public_pem)})
    elif message_type == api.MSG_SEND:
        recipient = _required_text(message, "to")
        api.get_public_key(recipient)
        envelope = message.get("env")
        if not isinstance(envelope, dict):
            raise CryptoError("invalid encrypted envelope")
        try:
            _inbox(recipient).put_nowait({"from": username, "env": envelope})
        except queue.Full as exc:
            raise CryptoError("recipient inbox is full") from exc
        channel.send({"type": api.MSG_OK})
    elif message_type == MSG_FETCH:
        inbox = _inbox(username)
        messages = []
        while True:
            try:
                messages.append(inbox.get_nowait())
            except queue.Empty:
                break
        channel.send({"type": api.MSG_OK, "messages": messages})
    elif message_type == api.MSG_UPLOAD:
        filename = _required_text(message, "name")
        _store_upload(username, filename, _required_text(message, "data"))
        channel.send({"type": api.MSG_OK})
    else:
        raise CryptoError("unsupported request type")


def handle_client(conn: socket.socket, server_priv: bytes, server_pub: bytes) -> None:
    """Serve one client connection and close it on disconnect or protocol error.

    Raises:
        Unexpected exceptions from request handling are logged by the worker thread.
    """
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
    """Accept connections and start one daemon worker thread per client.

    Raises:
        OSError: If accepting a client fails while the server is running.
        CryptoError: If the server identity cannot be loaded.
    """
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
    """Run the service until interrupted.

    Raises:
        OSError: If the listener cannot be created or accept fails.
        CryptoError: If the server identity is invalid.
    """
    listener = create_listener(host, port)
    try:
        identity = load_or_create_server_identity()
        address = listener.getsockname()
        logger.info("listening on %s:%s", address[0], address[1])
        print(f"Server fingerprint: {api.fingerprint(identity[1])}", flush=True)
        serve_forever(listener, identity=identity)
    finally:
        listener.close()