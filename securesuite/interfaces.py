import hashlib
import hmac as _hmac
import importlib
import json
import os
import struct

from .common import (  # noqa: F401  (re-exported for everyone)
    AES_KEY_LEN, NONCE_LEN, TAG_LEN, SALT_LEN, MAX_FRAME,
    MAX_UPLOAD_SIZE, AuthError, CryptoError, IntegrityError, UntrustedKeyError, b64d, b64e,
    MSG_LOGIN, MSG_REGISTER, MSG_GET_PUBKEY, MSG_SEND, MSG_UPLOAD, MSG_OK, MSG_ERROR,
    MSG_FETCH, MSG_ACK, MSG_DOWNLOAD, MSG_LIST_FILES, MSG_ROTATE_KEY, MSG_CHANGE_PASSWORD,
)

# ===========================================================================
# GROUP A -- symmetric crypto + hashing + data at rest   (owner: Member A)
# real code goes in: securesuite/symmetric.py and securesuite/hashing.py
# ===========================================================================

def random_key() -> bytes:
    return os.urandom(AES_KEY_LEN)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    return plaintext  # DUMMY


def aes_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return blob  # DUMMY


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.sha256(salt + password.encode()).digest()  # DUMMY


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_verify(data: bytes, digest: bytes) -> bool:
    return _hmac.compare_digest(sha256(data), digest)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    return _hmac.compare_digest(hmac_sha256(key, data), tag)


def encrypt_file(key: bytes, src: str, dst: str) -> None:
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(aes_encrypt(key, data))


def decrypt_file(key: bytes, src: str, dst: str) -> None:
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
    ident = os.urandom(8).hex().encode()  # DUMMY
    return b"PRIV-" + ident, b"PUB-" + ident


def wrap_key(public_pem: bytes, key: bytes) -> bytes:
    return public_pem + b"|" + key  # DUMMY


def unwrap_key(private_pem: bytes, wrapped: bytes) -> bytes:
    pub, _, key = wrapped.partition(b"|")  # DUMMY
    if pub != b"PUB-" + private_pem[len(b"PRIV-"):]:
        raise CryptoError("wrong private key")
    return key


def sign(private_pem: bytes, data: bytes) -> bytes:
    return hashlib.sha256(private_pem[len(b"PRIV-"):] + data).digest()  # DUMMY


def verify(public_pem: bytes, data: bytes, sig: bytes) -> bool:
    expected = hashlib.sha256(public_pem[len(b"PUB-"):] + data).digest()  # DUMMY
    return _hmac.compare_digest(expected, sig)


def fingerprint(public_pem: bytes) -> str:
    return hashlib.sha256(public_pem).hexdigest()


def hybrid_encrypt(recipient_pub: bytes, sender_priv: bytes, msg: bytes) -> dict:
    k = random_key()
    blob = aes_encrypt(k, sha256(msg) + msg)
    return {"wrapped_key": b64e(wrap_key(recipient_pub, k)),
            "blob": b64e(blob),
            "sig": b64e(sign(sender_priv, blob))}


def hybrid_decrypt(recipient_priv: bytes, sender_pub: bytes, env: dict) -> bytes:
    blob = b64d(env["blob"])
    if not verify(sender_pub, blob, b64d(env["sig"])):
        raise IntegrityError("bad signature")
    k = unwrap_key(recipient_priv, b64d(env["wrapped_key"]))
    payload = aes_decrypt(k, blob)
    if not sha256_verify(payload[32:], payload[:32]):
        raise IntegrityError("message digest mismatch")
    return payload[32:]


# Added after day 0, so these have no working dummy.

def public_from_private(private_pem: bytes) -> bytes:
    raise NotImplementedError


def sign_rotation(username: str, old_priv: bytes, new_priv: bytes) -> tuple:
    raise NotImplementedError


def verify_rotation(username: str, old_pub: bytes, new_pub: bytes,
                    old_sig: bytes, new_sig: bytes) -> bool:
    raise NotImplementedError


# ===========================================================================
# GROUP C -- authentication + key storage                 (owner: Member C)
# real code goes in: securesuite/auth.py  and/or  securesuite/keystore.py
# ===========================================================================

_USERS: dict = {}      # DUMMY in-memory stores
_TOKENS: dict = {}
_KEYSTORE: dict = {}


def register(username: str, password: str, public_pem: bytes) -> None:
    if username in _USERS:
        raise AuthError("user exists")
    _USERS[username] = {"pw": password, "pub": public_pem}  # DUMMY (plaintext!)


def login(username: str, password: str) -> str:
    u = _USERS.get(username)
    if not u or u["pw"] != password:
        raise AuthError("bad credentials")
    token = os.urandom(16).hex()
    _TOKENS[token] = username
    return token


def check_token(token: str):
    return _TOKENS.get(token)


def get_public_key(username: str) -> bytes:
    if username not in _USERS:
        raise AuthError("unknown user")
    return _USERS[username]["pub"]


def keystore_save(username: str, password: str, name: str, key: bytes) -> None:
    _KEYSTORE[(username, name)] = (password, key)  # DUMMY


def keystore_load(username: str, password: str, name: str) -> bytes:
    pw, key = _KEYSTORE[(username, name)]
    if pw != password:
        raise AuthError("wrong password")
    return key


# Added after day 0, so these have no working dummy.

def change_password(username: str, old: str, new: str, keep_token: str) -> None:
    raise NotImplementedError


def rotate_public_key(username: str, new_pem: bytes, old_sig: bytes, new_sig: bytes) -> None:
    raise NotImplementedError


def get_key_chain(username: str) -> tuple:
    raise NotImplementedError


def keystore_list(username: str) -> list:
    raise NotImplementedError


def keystore_delete(username: str, name: str) -> None:
    raise NotImplementedError


def keystore_change_password(username: str, old: str, new: str) -> None:
    raise NotImplementedError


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
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock) -> bytes:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ConnectionError("frame too large")
    return _recv_exact(sock, n)


class SecureChannel:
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
    send_frame(sock, server_pub)
    session_key = unwrap_key(server_priv, recv_frame(sock))
    return SecureChannel(sock, session_key)


def client_handshake(sock, pinned_fingerprint: str) -> "SecureChannel":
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
    "A": (["symmetric", "hashing"], ["random_key", "aes_encrypt", "aes_decrypt", "derive_key",
                          "sha256", "sha256_verify", "hmac_sha256", "hmac_verify",
                          "encrypt_file", "decrypt_file"]),
    "B": (["asymmetric"], ["generate_keypair", "wrap_key", "unwrap_key", "sign",
                           "verify", "fingerprint", "hybrid_encrypt", "hybrid_decrypt",
                           "public_from_private", "sign_rotation", "verify_rotation"]),
    "C": (["auth", "keystore"], ["register", "login", "check_token", "get_public_key",
                                 "keystore_save", "keystore_load", "change_password",
                                 "rotate_public_key", "get_key_chain", "keystore_list",
                                 "keystore_delete", "keystore_change_password"]),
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
