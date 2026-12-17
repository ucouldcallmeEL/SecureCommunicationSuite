import hashlib

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from . import interfaces as api
from .common import CryptoError, IntegrityError, b64d, b64e

_DIGEST_LEN = 32  # SHA-256


def generate_keypair() -> tuple[bytes, bytes]:
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()


def wrap_key(public_pem: bytes, key: bytes) -> bytes:
    try:
        public_key = RSA.import_key(public_pem)
        if public_key.has_private():
            public_key = public_key.publickey()
        return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(key)
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("RSA key wrapping failed") from exc


def unwrap_key(private_pem: bytes, wrapped: bytes) -> bytes:
    try:
        private_key = RSA.import_key(private_pem)
        if not private_key.has_private():
            raise ValueError("private key required")
        return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(wrapped)
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("RSA key unwrapping failed") from exc


def sign(private_pem: bytes, data: bytes) -> bytes:
    try:
        private_key = RSA.import_key(private_pem)
        if not private_key.has_private():
            raise ValueError("private key required")
        return pss.new(private_key).sign(SHA256.new(data))
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("RSA signing failed") from exc


def verify(public_pem: bytes, data: bytes, sig: bytes) -> bool:
    try:
        public_key = RSA.import_key(public_pem)
        if public_key.has_private():
            public_key = public_key.publickey()
        pss.new(public_key).verify(SHA256.new(data), sig)
        return True
    except (ValueError, TypeError, IndexError):
        return False


def fingerprint(public_pem: bytes) -> str:
    return hashlib.sha256(public_pem).hexdigest()


def public_from_private(private_pem: bytes) -> bytes:
    try:
        return RSA.import_key(private_pem).publickey().export_key()
    except (ValueError, TypeError, IndexError) as exc:
        raise CryptoError("invalid private key") from exc


def _rotation_statement(username: str, old_pub: bytes, new_pub: bytes) -> bytes:
    return (
        f"securesuite:key-rotation:v1:{username}:"
        f"{fingerprint(old_pub)}:{fingerprint(new_pub)}"
    ).encode("utf-8")


def sign_rotation(username: str, old_priv: bytes, new_priv: bytes) -> tuple[bytes, bytes]:
    statement = _rotation_statement(
        username, public_from_private(old_priv), public_from_private(new_priv)
    )
    return sign(old_priv, statement), sign(new_priv, statement)


def verify_rotation(
    username: str, old_pub: bytes, new_pub: bytes, old_sig: bytes, new_sig: bytes
) -> bool:
    statement = _rotation_statement(username, old_pub, new_pub)
    return verify(old_pub, statement, old_sig) and verify(new_pub, statement, new_sig)


def hybrid_encrypt(recipient_pub: bytes, sender_priv: bytes, msg: bytes) -> dict[str, str]:
    key = api.random_key()
    blob = api.aes_encrypt(key, api.sha256(msg) + msg)
    wrapped = wrap_key(recipient_pub, key)
    signature = sign(sender_priv, wrapped + blob)
    return {
        "wrapped_key": b64e(wrapped),
        "blob": b64e(blob),
        "sig": b64e(signature),
    }


def hybrid_decrypt(recipient_priv: bytes, sender_pub: bytes, env: dict) -> bytes:
    try:
        wrapped = b64d(env["wrapped_key"])
        blob = b64d(env["blob"])
        signature = b64d(env["sig"])
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise IntegrityError("malformed encrypted envelope") from exc

    if not verify(sender_pub, wrapped + blob, signature):
        raise IntegrityError("bad signature")
    key = unwrap_key(recipient_priv, wrapped)
    payload = api.aes_decrypt(key, blob)
    digest, msg = payload[:_DIGEST_LEN], payload[_DIGEST_LEN:]
    if not api.sha256_verify(msg, digest):
        raise IntegrityError("message digest mismatch")
    return msg
