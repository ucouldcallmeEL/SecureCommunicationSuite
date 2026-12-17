import hmac
import os
import re
import secrets
import sqlite3
import threading
import time

from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA

from . import interfaces as api
from .common import AuthError, CryptoError, SALT_LEN

_USERNAME = re.compile(r"^[A-Za-z0-9_]{3,32}$")
_DUMMY_SALT = b"\x00" * SALT_LEN
_WRITE_LOCK = threading.Lock()
_TOKEN_LOCK = threading.Lock()
_TOKENS: dict[str, tuple[str, float]] = {}
_TOKEN_TTL_SECONDS = 3600
_MAX_ROTATIONS = 100  # every contact downloads and verifies the whole history
_RESERVED = {"server"}  # keystore name used for the server's own storage key


def _database_path() -> str:
    data_dir = os.environ.get("SUITE_DATA_DIR", "data")
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    return os.path.join(data_dir, "users.db")


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(_database_path(), timeout=30)
    connection.execute(
        """CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            salt BLOB NOT NULL,
            pw_hash BLOB NOT NULL,
            public_pem BLOB NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS key_rotations(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            old_pem BLOB NOT NULL,
            old_sig BLOB NOT NULL,
            new_sig BLOB NOT NULL
        )"""
    )
    return connection


def _password_hash(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode("utf-8"), salt, 32, N=2**14, r=8, p=1)


def _check_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < 8:
        raise AuthError("password must be at least 8 characters")


def _check_public_key(public_pem: bytes) -> None:
    if not isinstance(public_pem, bytes):
        raise AuthError("invalid public key")
    try:
        if RSA.import_key(public_pem).has_private():
            raise ValueError("public key required")
    except (ValueError, TypeError, IndexError) as exc:
        raise AuthError("invalid public key") from exc


def register(username: str, password: str, public_pem: bytes) -> None:
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise AuthError("invalid username")
    if username.lower() in _RESERVED:
        raise AuthError("username is reserved")
    _check_password(password)
    _check_public_key(public_pem)

    salt = os.urandom(SALT_LEN)
    password_hash = _password_hash(password, salt)
    with _WRITE_LOCK:
        connection = _connect()
        try:
            # Usernames name files, and some filesystems ignore case.
            if connection.execute(
                "SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone():
                raise AuthError("user exists")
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


def change_password(username: str, old: str, new: str, keep_token: str) -> None:
    _check_password(new)
    if not isinstance(old, str):
        raise AuthError("bad credentials")
    with _WRITE_LOCK:
        connection = _connect()
        try:
            row = connection.execute(
                "SELECT salt, pw_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is None or not hmac.compare_digest(_password_hash(old, row[0]), row[1]):
                raise AuthError("bad credentials")
            salt = os.urandom(SALT_LEN)
            with connection:
                connection.execute(
                    "UPDATE users SET salt = ?, pw_hash = ? WHERE username = ?",
                    (salt, _password_hash(new, salt), username),
                )
        finally:
            connection.close()
    with _TOKEN_LOCK:
        for token in [t for t, (owner, _) in _TOKENS.items() if owner == username]:
            if token != keep_token:
                del _TOKENS[token]


def rotate_public_key(username: str, new_pem: bytes, old_sig: bytes, new_sig: bytes) -> None:
    _check_public_key(new_pem)
    with _WRITE_LOCK:
        connection = _connect()
        try:
            row = connection.execute(
                "SELECT public_pem FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is None:
                raise AuthError("unknown user")
            old_pem = bytes(row[0])
            if new_pem == old_pem or not api.verify_rotation(
                username, old_pem, new_pem, old_sig, new_sig
            ):
                raise CryptoError("key rotation is not signed by both keys")
            (count,) = connection.execute(
                "SELECT COUNT(*) FROM key_rotations WHERE username = ?", (username,)
            ).fetchone()
            if count >= _MAX_ROTATIONS:
                raise CryptoError("key rotation limit reached")
            with connection:
                connection.execute(
                    "INSERT INTO key_rotations(username, old_pem, old_sig, new_sig)"
                    " VALUES (?, ?, ?, ?)",
                    (username, old_pem, old_sig, new_sig),
                )
                connection.execute(
                    "UPDATE users SET public_pem = ? WHERE username = ?", (new_pem, username)
                )
        finally:
            connection.close()


def get_key_chain(username: str) -> tuple[bytes, list[tuple[bytes, bytes, bytes]]]:
    connection = _connect()
    try:
        connection.execute("BEGIN")  # one snapshot for both queries
        row = connection.execute(
            "SELECT public_pem FROM users WHERE username = ?", (username,)
        ).fetchone()
        rotations = connection.execute(
            "SELECT old_pem, old_sig, new_sig FROM key_rotations WHERE username = ? ORDER BY id",
            (username,),
        ).fetchall()
    finally:
        connection.close()
    if row is None:
        raise AuthError("unknown user")
    return bytes(row[0]), [(bytes(a), bytes(b), bytes(c)) for a, b, c in rotations]
