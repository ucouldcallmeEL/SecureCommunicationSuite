import os

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from .common import (
    AES_KEY_LEN,
    NONCE_LEN,
    TAG_LEN,
    CryptoError,
    IntegrityError,
)


def random_key() -> bytes:
    return get_random_bytes(AES_KEY_LEN)


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != AES_KEY_LEN:
        raise CryptoError("AES-256 key must be exactly 32 bytes")


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    _validate_key(key)
    if not isinstance(plaintext, bytes) or not isinstance(aad, bytes):
        raise CryptoError("plaintext and aad must be bytes")
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext


def aes_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    _validate_key(key)
    if not isinstance(blob, bytes) or len(blob) < NONCE_LEN + TAG_LEN:
        raise IntegrityError("encrypted data is truncated")
    if not isinstance(aad, bytes):
        raise CryptoError("aad must be bytes")

    nonce = blob[:NONCE_LEN]
    tag = blob[NONCE_LEN:NONCE_LEN + TAG_LEN]
    ciphertext = blob[NONCE_LEN + TAG_LEN:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise IntegrityError("bad authentication tag") from exc


def derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not isinstance(salt, bytes) or len(salt) != 16:
        raise CryptoError("password must be text and salt must be 16 bytes")
    try:
        return scrypt(password.encode("utf-8"), salt, AES_KEY_LEN, N=2**14, r=8, p=1)
    except (ValueError, TypeError) as exc:
        raise CryptoError("key derivation failed") from exc


def _atomic_write(dst: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(dst))
    os.makedirs(parent, exist_ok=True)
    temporary = dst + ".tmp"
    try:
        with open(temporary, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, dst)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def encrypt_file(key: bytes, src: str, dst: str) -> None:
    with open(src, "rb") as source:
        encrypted = aes_encrypt(key, source.read())
    _atomic_write(dst, encrypted)


def decrypt_file(key: bytes, src: str, dst: str) -> None:
    with open(src, "rb") as source:
        plaintext = aes_decrypt(key, source.read())
    _atomic_write(dst, plaintext)