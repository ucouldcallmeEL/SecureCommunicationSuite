"""SQLite-backed users, password authentication, and expiring sessions."""

import hmac
import os
import re
import secrets
import sqlite3
import threading
import time

from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA

from .common import AuthError, SALT_LEN

_USERNAME = re.compile(r"^[A-Za-z0-9_]{3,32}$")
_DUMMY_SALT = b"\x00" * SALT_LEN
_WRITE_LOCK = threading.Lock()
_TOKEN_LOCK = threading.Lock()
_TOKENS: dict[str, tuple[str, float]] = {}
_TOKEN_TTL_SECONDS = 3600


def _database_path() -> str:
    """Create and return the configured users database path.

    Raises:
        OSError: If the data directory cannot be created.
    """
    data_dir = os.environ.get("SUITE_DATA_DIR", "data")
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    return os.path.join(data_dir, "users.db")


def _connect() -> sqlite3.Connection:
    """Open a database connection and ensure the users table exists.

    Raises:
        sqlite3.Error: If SQLite cannot open or initialize the database.
    """
    connection = sqlite3.connect(_database_path(), timeout=30)
    connection.execute(
        """CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            salt BLOB NOT NULL,
            pw_hash BLOB NOT NULL,
            public_pem BLOB NOT NULL
        )"""
    )
    return connection


def _password_hash(password: str, salt: bytes) -> bytes:
    """Derive a password verifier using the project scrypt parameters.

    Raises:
        ValueError: If scrypt cannot derive a key.
    """
    return scrypt(password.encode("utf-8"), salt, 32, N=2**14, r=8, p=1)


def register(username: str, password: str, public_pem: bytes) -> None:
    """Create a user with a salted password hash and public RSA key.

    Raises:
        AuthError: If input is invalid or the username is already registered.
        sqlite3.Error: If the user record cannot be stored.
    """
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise AuthError("invalid username")
    if not isinstance(password, str) or len(password) < 8:
        raise AuthError("password must be at least 8 characters")
    if not isinstance(public_pem, bytes):
        raise AuthError("invalid public key")
    try:
        public_key = RSA.import_key(public_pem)
        if public_key.has_private():
            raise ValueError("public key required")
    except (ValueError, TypeError, IndexError) as exc:
        raise AuthError("invalid public key") from exc

    salt = os.urandom(SALT_LEN)
    password_hash = _password_hash(password, salt)
    with _WRITE_LOCK:
        connection = _connect()
        try:
            connection.execute(
                "INSERT INTO users(username, salt, pw_hash, public_pem) VALUES (?, ?, ?, ?)",
                (username, salt, password_hash, public_pem),
            )
            connection.commit()
            os.chmod(_database_path(), 0o600)
        except sqlite3.IntegrityError as exc:
            raise AuthError("user exists") from exc
        finally:
            connection.close()


def login(username: str, password: str) -> str:
    """Verify credentials and return a cryptographically random session token.

    Raises:
        AuthError: If the username or password is invalid.
        sqlite3.Error: If the user database cannot be queried.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        raise AuthError("bad credentials")
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT salt, pw_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        connection.close()

    if row is None:
        _password_hash(password, _DUMMY_SALT)
        raise AuthError("bad credentials")

    salt, expected_hash = row
    actual_hash = _password_hash(password, salt)
    if not hmac.compare_digest(actual_hash, expected_hash):
        raise AuthError("bad credentials")

    token = secrets.token_hex(32)
    with _TOKEN_LOCK:
        _TOKENS[token] = (username, time.time() + _TOKEN_TTL_SECONDS)
    return token


def check_token(token: str) -> str | None:
    """Return the token owner, or None when the token is invalid or expired.

    Raises:
        No expected exceptions; expired tokens are removed and return None.
    """
    now = time.time()
    with _TOKEN_LOCK:
        entry = _TOKENS.get(token)
        if entry is None:
            return None
        username, expires_at = entry
        if now >= expires_at:
            del _TOKENS[token]
            return None
        return username


def get_public_key(username: str) -> bytes:
    """Return a registered user's public key.

    Raises:
        AuthError: If the username is not registered.
        sqlite3.Error: If the user database cannot be queried.
    """
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT public_pem FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        raise AuthError("unknown user")
    return bytes(row[0])