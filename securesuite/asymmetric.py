"""RSA key management, signatures, and hybrid message encryption."""

import hashlib

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from . import interfaces as api
from .common import CryptoError, IntegrityError, b64d, b64e


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate RSA-2048 private and public keys in PEM format.

    Raises:
        ValueError: If key generation fails.
    """
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()


def wrap_key(public_pem: bytes, key: bytes) -> bytes:
    """Encrypt a short key for a recipient using RSA-OAEP with SHA-256.

    Raises:
        CryptoError: If the public key or key material is invalid.
    """
    try:
        public_key = RSA.import_key(public_pem)
        if public_key.has_private():
            public_key = public_key.publickey()
        return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(key)
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("RSA key wrapping failed") from exc


def unwrap_key(private_pem: bytes, wrapped: bytes) -> bytes:
    """Decrypt an RSA-OAEP-wrapped key.

    Raises:
        CryptoError: If the private key is invalid or decryption fails.
    """
    try:
        private_key = RSA.import_key(private_pem)
        if not private_key.has_private():
            raise ValueError("private key required")
        return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(wrapped)
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("RSA key unwrapping failed") from exc


def sign(private_pem: bytes, data: bytes) -> bytes:
    """Sign bytes using RSA-PSS with SHA-256.

    Raises:
        CryptoError: If the private key or message is invalid.
    """
    try:
        private_key = RSA.import_key(private_pem)
        if not private_key.has_private():
            raise ValueError("private key required")
        return pss.new(private_key).sign(SHA256.new(data))
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("RSA signing failed") from exc


def verify(public_pem: bytes, data: bytes, sig: bytes) -> bool:
    """Check an RSA-PSS signature; return False for malformed or invalid input.

    Raises:
        No exceptions for invalid key or signature data; those return False.
    """
    try:
        public_key = RSA.import_key(public_pem)
        if public_key.has_private():
            public_key = public_key.publickey()
        pss.new(public_key).verify(SHA256.new(data), sig)
        return True
    except (ValueError, TypeError, IndexError):
        return False


def fingerprint(public_pem: bytes) -> str:
    """Return the lowercase SHA-256 fingerprint of a public key.

    Raises:
        TypeError: If public_pem is not bytes-like.
    """
    return hashlib.sha256(public_pem).hexdigest()


def hybrid_encrypt(recipient_pub: bytes, sender_priv: bytes, msg: bytes) -> dict[str, str]:
    """Encrypt a message with AES-GCM and sign its wrapped key and ciphertext.

    Raises:
        CryptoError: If encryption, key wrapping, or signing fails.
    """
    key = api.random_key()
    blob = api.aes_encrypt(key, msg)
    wrapped = wrap_key(recipient_pub, key)
    signature = sign(sender_priv, wrapped + blob)
    return {
        "wrapped_key": b64e(wrapped),
        "blob": b64e(blob),
        "sig": b64e(signature),
    }


def hybrid_decrypt(recipient_priv: bytes, sender_pub: bytes, env: dict) -> bytes:
    """Verify and decrypt a hybrid envelope, rejecting tampered data.

    Raises:
        IntegrityError: If the envelope or signature is invalid.
        CryptoError: If key unwrapping fails.
    """
    try:
        wrapped = b64d(env["wrapped_key"])
        blob = b64d(env["blob"])
        signature = b64d(env["sig"])
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise IntegrityError("malformed encrypted envelope") from exc

    if not verify(sender_pub, wrapped + blob, signature):
        raise IntegrityError("bad signature")
    key = unwrap_key(recipient_priv, wrapped)
    return api.aes_decrypt(key, blob)