import json
import sqlite3
import threading
import time

from . import auth
from .common import CryptoError

MAX_MESSAGES = 256                     # per recipient
MAX_ENVELOPE = 1024 * 1024             # bytes of JSON per message
MAX_PAGE = 8 * 1024 * 1024             # bytes of JSON per FETCH reply, under MAX_FRAME
_LOCK = threading.Lock()


def _connect() -> sqlite3.Connection:
    connection = auth._connect()
    connection.execute(
        """CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            envelope TEXT NOT NULL,
            created_at REAL NOT NULL
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS messages_by_recipient ON messages(recipient, id)"
    )
    return connection


def store(sender: str, recipient: str, envelope: dict) -> None:
    encoded = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)
    try:
        size = len(encoded.encode("utf-8"))
    except UnicodeEncodeError as exc:  # it could never be sent back out
        raise CryptoError("invalid encrypted envelope") from exc
    if size > MAX_ENVELOPE:
        raise CryptoError("message is too large")
    with _LOCK:
        connection = _connect()
        try:
            (count,) = connection.execute(
                "SELECT COUNT(*) FROM messages WHERE recipient = ?", (recipient,)
            ).fetchone()
            if count >= MAX_MESSAGES:
                raise CryptoError("recipient inbox is full")
            with connection:
                connection.execute(
                    "INSERT INTO messages(sender, recipient, envelope, created_at)"
                    " VALUES (?, ?, ?, ?)",
                    (sender, recipient, encoded, time.time()),
                )
        finally:
            connection.close()


def page(recipient: str, after: int) -> list[dict]:
    connection = _connect()
    try:
        messages, size = [], 0
        for message_id, sender, encoded in connection.execute(
            "SELECT id, sender, envelope FROM messages"
            " WHERE recipient = ? AND id > ? ORDER BY id",
            (recipient, after),
        ):
            size += len(encoded.encode("utf-8"))
            if messages and size > MAX_PAGE:
                break
            messages.append({"id": message_id, "from": sender, "env": json.loads(encoded)})
        return messages
    finally:
        connection.close()


def acknowledge(recipient: str, ids: list[int]) -> None:
    with _LOCK:
        connection = _connect()
        try:
            with connection:
                connection.executemany(
                    "DELETE FROM messages WHERE recipient = ? AND id = ?",
                    [(recipient, message_id) for message_id in ids],
                )
        finally:
            connection.close()
