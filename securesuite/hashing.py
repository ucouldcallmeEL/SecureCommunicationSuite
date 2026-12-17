import hmac

from Crypto.Hash import HMAC, SHA256


def sha256(data: bytes) -> bytes:
    return SHA256.new(data).digest()


def sha256_verify(data: bytes, digest: bytes) -> bool:
    return hmac.compare_digest(sha256(data), digest)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return HMAC.new(key, msg=data, digestmod=SHA256).digest()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(hmac_sha256(key, data), tag)
