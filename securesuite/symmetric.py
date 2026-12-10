"""Symmetric encryption, hashing, and encrypted file helpers."""

import hmac
import os

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256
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
    """Generate an AES-256 key.

    Raises:
        OSError: If the operating system cannot provide random bytes.
    """
    return get_random_bytes(AES_KEY_LEN)


def _validate_key(key: bytes) -> None:
    """Reject keys with an invalid type or length.

    Raises:
        CryptoError: If key is not exactly 32 bytes.
    """
    if not isinstance(key, bytes) or len(key) != AES_KEY_LEN:
        raise CryptoError("AES-256 key must be exactly 32 bytes")


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt bytes with AES-GCM; return nonce | tag | ciphertext.

    Raises:
        CryptoError: If the key, plaintext, or AAD has an invalid type or length.
    """
    _validate_key(key)
    if not isinstance(plaintext, bytes) or not isinstance(aad, bytes):
        raise CryptoError("plaintext and aad must be bytes")
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext


def aes_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt an AES-GCM blob, rejecting malformed or unauthenticated data.

    Raises:
        CryptoError: If the key or AAD is invalid.
        IntegrityError: If the blob is truncated or authentication fails.
    """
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
    """Derive a 32-byte key from a password and 16-byte salt using scrypt.

    Raises:
        CryptoError: If the password or salt is invalid or derivation fails.
    """
    if not isinstance(password, str) or not isinstance(salt, bytes) or len(salt) != 16:
        raise CryptoError("password must be text and salt must be 16 bytes")
    try:
        return scrypt(password.encode("utf-8"), salt, AES_KEY_LEN, N=2**14, r=8, p=1)
    except (ValueError, TypeError) as exc:
        raise CryptoError("key derivation failed") from exc


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest of bytes.

    Raises:
        TypeError: If data is not accepted by the hash implementation.
    """
    return SHA256.new(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return an HMAC-SHA-256 authentication tag.

    Raises:
        TypeError: If key or data is not bytes-like.
    """
    return HMAC.new(key, msg=data, digestmod=SHA256).digest()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    """Verify an HMAC tag using a constant-time comparison.

    Raises:
        TypeError: If key, data, or tag has an invalid type.
    """
    return hmac.compare_digest(hmac_sha256(key, data), tag)


def _atomic_write(dst: str, data: bytes) -> None:
    """Write bytes through a temporary file and atomically replace dst.

    Raises:
        OSError: If the temporary file cannot be written or replaced.
    """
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
    """Encrypt a file atomically; source data is not written to the destination.

    Raises:
        OSError: If the source cannot be read or destination cannot be written.
        CryptoError: If key validation or encryption fails.
    """
    with open(src, "rb") as source:
        encrypted = aes_encrypt(key, source.read())
    _atomic_write(dst, encrypted)


def decrypt_file(key: bytes, src: str, dst: str) -> None:
    """Authenticate and decrypt a file before atomically writing plaintext.

    Raises:
        OSError: If the source cannot be read or destination cannot be written.
        CryptoError: If key validation fails.
        IntegrityError: If encrypted file authentication fails.
    """
    with open(src, "rb") as source:
        plaintext = aes_decrypt(key, source.read())
    _atomic_write(dst, plaintext)