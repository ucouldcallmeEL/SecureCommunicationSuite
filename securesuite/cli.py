"""Command-line interface for the secure communication suite."""

import argparse
import getpass
import os
import sys

from . import client, interfaces as api, server
from .common import AuthError, CryptoError, IntegrityError, SALT_LEN


def _write_atomic(path: str, data: bytes) -> None:
    """Atomically write file data through a temporary path.

    Raises:
        OSError: If the destination cannot be written.
    """
    temporary = path + ".tmp"
    try:
        with open(temporary, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _connection_options(parser: argparse.ArgumentParser) -> None:
    """Add server connection and fingerprint arguments to a subcommand."""
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--fp", required=True, help="pinned server SHA-256 fingerprint")


def _build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for all supported actions."""
    parser = argparse.ArgumentParser(prog="securesuite")
    commands = parser.add_subparsers(dest="command", required=True)

    serve_parser = commands.add_parser("serve", help="run the TCP server")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=5000)

    register_parser = commands.add_parser("register", help="register a user")
    register_parser.add_argument("--user", required=True)
    _connection_options(register_parser)

    send_parser = commands.add_parser("send", help="send an end-to-end encrypted message")
    send_parser.add_argument("--user", required=True)
    send_parser.add_argument("--to", required=True)
    send_parser.add_argument("--text", required=True)
    _connection_options(send_parser)

    inbox_parser = commands.add_parser("inbox", help="fetch and decrypt inbox messages")
    inbox_parser.add_argument("--user", required=True)
    _connection_options(inbox_parser)

    encrypt_parser = commands.add_parser("encrypt-file", help="encrypt a file with a password")
    encrypt_parser.add_argument("source")
    encrypt_parser.add_argument("destination")

    decrypt_parser = commands.add_parser("decrypt-file", help="decrypt a password-protected file")
    decrypt_parser.add_argument("source")
    decrypt_parser.add_argument("destination")

    hash_parser = commands.add_parser("hash", help="print a file's SHA-256 digest")
    hash_parser.add_argument("file")
    return parser


def _run_register(args: argparse.Namespace) -> None:
    """Prompt for a password and register the requested user.

    Raises:
        AuthError: If password confirmation or server registration fails.
        CryptoError: If local key storage or the secure connection fails.
        OSError: If the server cannot be reached.
    """
    password = getpass.getpass("New password (at least 8 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise AuthError("passwords do not match")
    channel = client.connect(args.server, args.port, args.fp)
    try:
        client.register(channel, args.user, password)
    finally:
        channel.sock.close()
    print(f"Registered {args.user}.")


def _run_send(args: argparse.Namespace) -> None:
    """Authenticate and send a message to another user.

    Raises:
        AuthError: If authentication, recipient lookup, or local key loading fails.
        CryptoError: If encryption or message delivery fails.
        OSError: If the server cannot be reached.
    """
    password = getpass.getpass("Password: ")
    channel = client.connect(args.server, args.port, args.fp)
    try:
        token = client.login(channel, args.user, password)
        client.send_message(channel, token, args.user, password, args.to, args.text)
    finally:
        channel.sock.close()
    print("Message sent.")


def _run_inbox(args: argparse.Namespace) -> None:
    """Authenticate, fetch the inbox, and print decrypted messages.

    Raises:
        AuthError: If authentication or local key loading fails.
        CryptoError: If message decryption fails.
        OSError: If the server cannot be reached.
    """
    password = getpass.getpass("Password: ")
    channel = client.connect(args.server, args.port, args.fp)
    try:
        token = client.login(channel, args.user, password)
        messages = client.fetch(channel, token, args.user, password)
    finally:
        channel.sock.close()
    if not messages:
        print("Inbox is empty.")
    for message in messages:
        print(f'{message["from"]}: {message["text"]}')


def _run_file_encryption(source: str, destination: str) -> None:
    """Encrypt a file using a password-derived key and a random salt.

    Raises:
        OSError: If the source cannot be read or destination cannot be written.
        CryptoError: If key derivation or encryption fails.
    """
    password = getpass.getpass("Password: ")
    with open(source, "rb") as file:
        plaintext = file.read()
    salt = os.urandom(SALT_LEN)
    key = api.derive_key(password, salt)
    _write_atomic(destination, salt + api.aes_encrypt(key, plaintext))


def _run_file_decryption(source: str, destination: str) -> None:
    """Authenticate and decrypt a password-protected file.

    Raises:
        OSError: If the source cannot be read or destination cannot be written.
        CryptoError: If key derivation fails.
        IntegrityError: If the file is truncated or authentication fails.
    """
    password = getpass.getpass("Password: ")
    with open(source, "rb") as file:
        encrypted = file.read()
    if len(encrypted) < SALT_LEN + 28:
        raise IntegrityError("encrypted file is truncated")
    salt, blob = encrypted[:SALT_LEN], encrypted[SALT_LEN:]
    key = api.derive_key(password, salt)
    _write_atomic(destination, api.aes_decrypt(key, blob))


def main(argv: list[str] | None = None) -> int:
    """Run a CLI command and return an exit status.

    Raises:
        SystemExit: If argparse encounters invalid command-line arguments.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            server.serve(args.host, args.port)
        elif args.command == "register":
            _run_register(args)
        elif args.command == "send":
            _run_send(args)
        elif args.command == "inbox":
            _run_inbox(args)
        elif args.command == "encrypt-file":
            _run_file_encryption(args.source, args.destination)
            print(f"Encrypted file written to {args.destination}.")
        elif args.command == "decrypt-file":
            _run_file_decryption(args.source, args.destination)
            print(f"Decrypted file written to {args.destination}.")
        elif args.command == "hash":
            with open(args.file, "rb") as file:
                print(api.sha256(file.read()).hex())
    except KeyboardInterrupt:
        return 130
    except (AuthError, CryptoError, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())