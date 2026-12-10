"""Shared, dependency-free pieces. REAL modules may import this freely."""
import base64


class CryptoError(Exception):
    """Generic crypto failure."""


class IntegrityError(CryptoError):
    """Bad GCM tag / HMAC / signature / replayed or out-of-order frame."""


class AuthError(Exception):
    """Bad username/password/token."""


AES_KEY_LEN = 32          # AES-256
NONCE_LEN = 12            # GCM nonce
TAG_LEN = 16              # GCM tag
SALT_LEN = 16
MAX_FRAME = 16 * 1024 * 1024

# Message "type" values used on the wire (JSON dicts, binary values are base64 str)
MSG_LOGIN = "LOGIN"
MSG_REGISTER = "REGISTER"
MSG_GET_PUBKEY = "GET_PUBKEY"
MSG_SEND = "SEND_MSG"
MSG_UPLOAD = "UPLOAD_FILE"
MSG_OK = "OK"
MSG_ERROR = "ERROR"


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))
