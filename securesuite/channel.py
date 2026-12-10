"""Length-prefixed framing and authenticated, replay-protected TCP channels."""

import json
import socket
import struct

from . import interfaces as api
from .common import IntegrityError, MAX_FRAME

SOCKET_TIMEOUT_SECONDS = 30


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes.

    Raises:
        ConnectionError: If the peer disconnects before n bytes arrive.
        OSError: If the socket read fails.
    """
    chunks = bytearray()
    while len(chunks) < n:
        chunk = sock.recv(n - len(chunks))
        if not chunk:
            raise ConnectionError("socket closed")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, data: bytes) -> None:
    """Send one frame with a four-byte big-endian length prefix.

    Raises:
        TypeError: If data is not bytes.
        ValueError: If data exceeds MAX_FRAME.
        OSError: If the socket write fails.
    """
    if not isinstance(data, bytes):
        raise TypeError("frame data must be bytes")
    if len(data) > MAX_FRAME:
        raise ValueError("frame too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: socket.socket) -> bytes:
    """Receive one complete frame and reject frames over MAX_FRAME.

    Raises:
        ConnectionError: If the frame is too large or the peer disconnects.
        OSError: If the socket read fails.
    """
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ConnectionError("frame too large")
    return _recv_exact(sock, length)


class SecureChannel:
    """Exchange JSON objects over a socket with AEAD and sequence checks."""

    def __init__(self, sock: socket.socket, session_key: bytes, is_client: bool = False):
        """Create a channel with direction-specific keys.

        Raises:
            ValueError: If session_key is not 32 bytes.
        """
        if not isinstance(session_key, bytes) or len(session_key) != 32:
            raise ValueError("session key must be 32 bytes")
        self.sock = sock
        client_to_server = api.hmac_sha256(session_key, b"secure-channel:c2s")
        server_to_client = api.hmac_sha256(session_key, b"secure-channel:s2c")
        self.send_key = client_to_server if is_client else server_to_client
        self.recv_key = server_to_client if is_client else client_to_server
        self.send_seq = 0
        self.recv_seq = 0

    def send(self, obj: dict) -> None:
        """Encrypt and send a JSON object with the next sequence number.

        Raises:
            TypeError: If obj is not a dictionary or cannot be serialized.
            ValueError: If the encrypted message exceeds MAX_FRAME.
            OSError: If the socket write fails.
        """
        if not isinstance(obj, dict):
            raise TypeError("channel messages must be dictionaries")
        payload = dict(obj, seq=self.send_seq)
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        send_frame(self.sock, api.aes_encrypt(self.send_key, encoded))
        self.send_seq += 1

    def recv(self) -> dict:
        """Receive and authenticate the next in-order JSON object.

        Raises:
            IntegrityError: If authentication, JSON decoding, or sequence checks fail.
            ConnectionError: If the peer disconnects or sends an oversized frame.
            OSError: If the socket read fails.
        """
        try:
            plaintext = api.aes_decrypt(self.recv_key, recv_frame(self.sock))
            obj = json.loads(plaintext.decode("utf-8"))
        except IntegrityError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
            raise IntegrityError("invalid channel message") from exc
        if not isinstance(obj, dict):
            raise IntegrityError("channel message must be a JSON object")
        sequence = obj.pop("seq", None)
        if type(sequence) is not int or sequence != self.recv_seq:
            raise IntegrityError("replayed or out-of-order frame")
        self.recv_seq += 1
        return obj


def server_handshake(
    sock: socket.socket, server_priv: bytes, server_pub: bytes
) -> SecureChannel:
    """Send the server key, unwrap the client session key, and start a channel.

    Raises:
        CryptoError: If the wrapped session key cannot be decrypted.
        ConnectionError: If the client disconnects during the handshake.
        OSError: If a socket operation fails.
    """
    sock.settimeout(SOCKET_TIMEOUT_SECONDS)
    api.send_frame(sock, server_pub)
    session_key = api.unwrap_key(server_priv, api.recv_frame(sock))
    return SecureChannel(sock, session_key, is_client=False)


def client_handshake(sock: socket.socket, pinned_fingerprint: str) -> SecureChannel:
    """Verify the pinned server key and establish a client-side channel.

    Raises:
        IntegrityError: If the server fingerprint does not match.
        CryptoError: If session-key wrapping fails.
        ConnectionError: If the server disconnects during the handshake.
        OSError: If a socket operation fails.
    """
    sock.settimeout(SOCKET_TIMEOUT_SECONDS)
    server_pub = api.recv_frame(sock)
    if api.fingerprint(server_pub) != pinned_fingerprint:
        raise IntegrityError("server key does not match pinned fingerprint")
    session_key = api.random_key()
    api.send_frame(sock, api.wrap_key(server_pub, session_key))
    return SecureChannel(sock, session_key, is_client=True)