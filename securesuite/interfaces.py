"""
interfaces.py -- THE CONTRACT. Agreed by all 4 members on day 0.

* Every function below has a signature, a docstring and a DUMMY body so the
  whole app runs end to end from day one (dummies are INSECURE on purpose).
* Do NOT change a signature without telling the whole group.
* Each owner writes the REAL code in their own module (see GROUPS at the
  bottom). As soon as that module exists, its functions automatically replace
  the dummies here and STUBS[<group>] becomes False.

Rules for REAL modules:
  - import only `common`, the standard library and PyCryptodome at top level
  - to call another member's function use:  from . import interfaces as api
    and then call api.aes_encrypt(...) at call time (never `from .interfaces
    import aes_encrypt`, it would freeze the dummy).

Wire format: every message is a JSON dict with a "type" field; every binary
value inside it is a base64 string (use b64e / b64d from common).
"""
import hashlib
import hmac as _hmac
import importlib
import json
import os
import struct

from .common import (  # noqa: F401  (re-exported for everyone)
    AES_KEY_LEN, NONCE_LEN, TAG_LEN, SALT_LEN, MAX_FRAME,
    AuthError, CryptoError, IntegrityError, b64d, b64e,
    MSG_LOGIN, MSG_REGISTER, MSG_GET_PUBKEY, MSG_SEND, MSG_UPLOAD, MSG_OK, MSG_ERROR,
)

# ===========================================================================
# GROUP A -- symmetric crypto + hashing + data at rest   (owner: Member A)
# real code goes in: securesuite/symmetric.py
# ===========================================================================

def random_key() -> bytes:
    """32 fresh random bytes (AES-256 key)."""
    return os.urandom(AES_KEY_LEN)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM. Returns nonce(12) | tag(16) | ciphertext. Fresh random
    nonce on EVERY call (never reuse a cipher object or a nonce)."""
    return plaintext  # DUMMY


def aes_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Inverse of aes_encrypt. Raises IntegrityError if the tag is wrong
    (tampered data, wrong key or wrong aad)."""
    return blob  # DUMMY


def derive_key(password: str, salt: bytes) -> bytes:
    """Password -> 32-byte key (scrypt). Same password+salt => same key."""
    return hashlib.sha256(salt + password.encode()).digest()  # DUMMY


def sha256(data: bytes) -> bytes:
    """32-byte SHA-256 digest."""
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """32-byte HMAC-SHA256 tag."""
    return _hmac.new(key, data, hashlib.sha256).digest()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time check of an HMAC tag (use hmac.compare_digest)."""
    return _hmac.compare_digest(hmac_sha256(key, data), tag)


def encrypt_file(key: bytes, src: str, dst: str) -> None:
    """Encrypt file `src` into `dst` (data at rest). Uses aes_encrypt."""
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(aes_encrypt(key, data))


def decrypt_file(key: bytes, src: str, dst: str) -> None:
    """Inverse of encrypt_file. Raises IntegrityError on tamper."""
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(aes_decrypt(key, data))


# ===========================================================================
# GROUP B -- asymmetric crypto                            (owner: Member B)
# real code goes in: securesuite/asymmetric.py
# Keys are PEM bytes. RSA-2048, OAEP(SHA-256) for wrapping, PSS(SHA-256) for sigs.
# ===========================================================================

def generate_keypair() -> tuple:
    """Returns (private_pem: bytes, public_pem: bytes)."""
    ident = os.urandom(8).hex().encode()  # DUMMY
    return b"PRIV-" + ident, b"PUB-" + ident


def wrap_key(public_pem: bytes, key: bytes) -> bytes:
    """Encrypt a short secret (e.g. an AES key) for the owner of public_pem."""
    return public_pem + b"|" + key  # DUMMY


def unwrap_key(private_pem: bytes, wrapped: bytes) -> bytes:
    """Inverse of wrap_key. Raises CryptoError on failure."""
    pub, _, key = wrapped.partition(b"|")  # DUMMY
    if pub != b"PUB-" + private_pem[len(b"PRIV-"):]:
        raise CryptoError("wrong private key")
    return key


def sign(private_pem: bytes, data: bytes) -> bytes:
    """Signature over data (RSA-PSS)."""
    return hashlib.sha256(private_pem[len(b"PRIV-"):] + data).digest()  # DUMMY


def verify(public_pem: bytes, data: bytes, sig: bytes) -> bool:
    """True if sig is valid for data under public_pem. Never raises on a bad sig."""
    expected = hashlib.sha256(public_pem[len(b"PUB-"):] + data).digest()  # DUMMY
    return _hmac.compare_digest(expected, sig)


def fingerprint(public_pem: bytes) -> str:
    """Hex SHA-256 of the public key bytes (used for key pinning)."""
    return hashlib.sha256(public_pem).hexdigest()


def hybrid_encrypt(recipient_pub: bytes, sender_priv: bytes, msg: bytes) -> dict:
    """End-to-end message: random AES key encrypts msg, key is wrapped for the
    recipient, and the blob is signed by the sender.
    Returns {"wrapped_key": b64, "blob": b64, "sig": b64}."""
    k = random_key()
    blob = aes_encrypt(k, msg)
    return {"wrapped_key": b64e(wrap_key(recipient_pub, k)),
            "blob": b64e(blob),
            "sig": b64e(sign(sender_priv, blob))}


def hybrid_decrypt(recipient_priv: bytes, sender_pub: bytes, env: dict) -> bytes:
    """Verify signature, unwrap key, decrypt. Raises IntegrityError if the
    signature or tag is bad."""
    blob = b64d(env["blob"])
    if not verify(sender_pub, blob, b64d(env["sig"])):
        raise IntegrityError("bad signature")
    k = unwrap_key(recipient_priv, b64d(env["wrapped_key"]))
    return aes_decrypt(k, blob)


# ===========================================================================
# GROUP C -- authentication + key storage                 (owner: Member C)
# real code goes in: securesuite/auth.py  and/or  securesuite/keystore.py
# ===========================================================================

_USERS: dict = {}      # DUMMY in-memory stores
_TOKENS: dict = {}
_KEYSTORE: dict = {}


def register(username: str, password: str, public_pem: bytes) -> None:
    """Create a user (salted scrypt hash of the password, public key stored).
    Raises AuthError if the username exists."""
    if username in _USERS:
        raise AuthError("user exists")
    _USERS[username] = {"pw": password, "pub": public_pem}  # DUMMY (plaintext!)


def login(username: str, password: str) -> str:
    """Verify credentials, return a random session token. Raises AuthError."""
    u = _USERS.get(username)
    if not u or u["pw"] != password:
        raise AuthError("bad credentials")
    token = os.urandom(16).hex()
    _TOKENS[token] = username
    return token


def check_token(token: str):
    """Returns the username owning the token, or None."""
    return _TOKENS.get(token)


def get_public_key(username: str) -> bytes:
    """Public PEM of a registered user. Raises AuthError if unknown."""
    if username not in _USERS:
        raise AuthError("unknown user")
    return _USERS[username]["pub"]


def keystore_save(username: str, password: str, name: str, key: bytes) -> None:
    """Store `key` under `name`, encrypted at rest with a key derived from
    the user's password (derive_key + aes_encrypt)."""
    _KEYSTORE[(username, name)] = (password, key)  # DUMMY


def keystore_load(username: str, password: str, name: str) -> bytes:
    """Load and decrypt a stored key. Raises AuthError on wrong password /
    IntegrityError on tamper / KeyError if the name does not exist."""
    pw, key = _KEYSTORE[(username, name)]
    if pw != password:
        raise AuthError("wrong password")
    return key


# ===========================================================================
# GROUP D -- network, handshake, app shell                (owner: Member D)
# real code goes in: securesuite/channel.py
# ===========================================================================

def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf += chunk
    return buf


def send_frame(sock, data: bytes) -> None:
    """4-byte big-endian length prefix + data."""
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock) -> bytes:
    """Read exactly one frame (loop until all bytes arrive). Reject
    lengths > MAX_FRAME."""
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ConnectionError("frame too large")
    return _recv_exact(sock, n)


class SecureChannel:
    """Encrypted, replay-protected JSON channel over a socket.
    send(obj): obj + seq counter -> JSON -> aes_encrypt(session_key) -> frame.
    recv(): frame -> aes_decrypt -> JSON; raises IntegrityError if the
    sequence number is not the expected next one (replay / reorder)."""

    def __init__(self, sock, session_key: bytes):
        self.sock = sock
        self.key = session_key
        self.send_seq = 0
        self.recv_seq = 0

    def send(self, obj: dict) -> None:
        payload = dict(obj, seq=self.send_seq)
        self.send_seq += 1
        send_frame(self.sock, aes_encrypt(self.key, json.dumps(payload).encode()))

    def recv(self) -> dict:
        data = aes_decrypt(self.key, recv_frame(self.sock))
        obj = json.loads(data.decode())
        if obj.pop("seq", None) != self.recv_seq:
            raise IntegrityError("replayed or out-of-order frame")
        self.recv_seq += 1
        return obj


def server_handshake(sock, server_priv: bytes, server_pub: bytes) -> "SecureChannel":
    """Server side: send public key, receive wrapped session key, unwrap it,
    return a SecureChannel."""
    send_frame(sock, server_pub)
    session_key = unwrap_key(server_priv, recv_frame(sock))
    return SecureChannel(sock, session_key)


def client_handshake(sock, pinned_fingerprint: str) -> "SecureChannel":
    """Client side: receive server public key, check fingerprint(pub) ==
    pinned_fingerprint (else raise IntegrityError), generate session key, send
    it wrapped, return a SecureChannel."""
    server_pub = recv_frame(sock)
    if fingerprint(server_pub) != pinned_fingerprint:
        raise IntegrityError("server key does not match pinned fingerprint")
    session_key = random_key()
    send_frame(sock, wrap_key(server_pub, session_key))
    return SecureChannel(sock, session_key)


# ===========================================================================
# AUTO-SWAP: replace dummies with real code once a member's module exists.
# (must stay at the bottom of the file)
# ===========================================================================
GROUPS = {
    "A": (["symmetric"], ["random_key", "aes_encrypt", "aes_decrypt", "derive_key",
                          "sha256", "hmac_sha256", "hmac_verify",
                          "encrypt_file", "decrypt_file"]),
    "B": (["asymmetric"], ["generate_keypair", "wrap_key", "unwrap_key", "sign",
                           "verify", "fingerprint", "hybrid_encrypt", "hybrid_decrypt"]),
    "C": (["auth", "keystore"], ["register", "login", "check_token", "get_public_key",
                                 "keystore_save", "keystore_load"]),
    "D": (["channel"], ["send_frame", "recv_frame", "SecureChannel",
                        "server_handshake", "client_handshake"]),
}

STUBS = {g: True for g in GROUPS}  # True = still running on dummies


def _swap_in_real_modules() -> None:
    for group, (modnames, names) in GROUPS.items():
        for modname in modnames:
            full = f"{__package__}.{modname}"
            try:
                mod = importlib.import_module(full)
            except ModuleNotFoundError as e:
                if e.name != full:      # a real import error inside the module
                    raise
                continue
            STUBS[group] = False
            for n in names:
                if hasattr(mod, n):
                    globals()[n] = getattr(mod, n)


_swap_in_real_modules()
