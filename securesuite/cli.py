import argparse
import contextlib
import getpass
import os
import sys

from . import client, interfaces as api, known_keys, server
from .common import AuthError, CryptoError, IntegrityError, SALT_LEN


def _write_atomic(path: str, data: bytes) -> None:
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


def _connection_options(parser: argparse.ArgumentParser, fp_required: bool = True) -> None:
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--fp", required=fp_required, help="pinned server SHA-256 fingerprint")


def _build_parser() -> argparse.ArgumentParser:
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

    upload_parser = commands.add_parser("upload", help="store a file encrypted on the server")
    upload_parser.add_argument("--user", required=True)
    upload_parser.add_argument("--file", required=True)
    upload_parser.add_argument("--name", help="name on the server (default: the file's name)")
    _connection_options(upload_parser)

    download_parser = commands.add_parser("download", help="retrieve one of your stored files")
    download_parser.add_argument("--user", required=True)
    download_parser.add_argument("--name", required=True)
    download_parser.add_argument(
        "--out", help="where to save it (default: downloads/<user>/<name> in the data directory)"
    )
    _connection_options(download_parser)

    files_parser = commands.add_parser("files", help="list your files on the server")
    files_parser.add_argument("--user", required=True)
    _connection_options(files_parser)

    keys = commands.add_parser("keys", help="manage your keys and trusted contacts")
    key_commands = keys.add_subparsers(dest="key_command", required=True)
    for name, text in (
        ("list", "list the keys in your local keystore"),
        ("fingerprint", "show your public key fingerprint to share with contacts"),
        ("contacts", "list the contact fingerprints you trust"),
    ):
        key_commands.add_parser(name, help=text).add_argument("--user", required=True)
    trust_parser = key_commands.add_parser(
        "trust", help="trust a contact's fingerprint after confirming it with them"
    )
    trust_parser.add_argument("--user", required=True)
    trust_parser.add_argument("--contact", required=True)
    trust_parser.add_argument("--fingerprint", required=True)
    rotate_parser = key_commands.add_parser("rotate", help="replace your RSA key pair")
    rotate_parser.add_argument("--user", required=True)
    _connection_options(rotate_parser)
    passwd_parser = key_commands.add_parser(
        "passwd", help="change the password for your account and keystore"
    )
    passwd_parser.add_argument("--user", required=True)
    passwd_parser.add_argument(
        "--local-only", action="store_true",
        help="re-encrypt only this keystore, if the account password already changed",
    )
    _connection_options(passwd_parser, fp_required=False)

    encrypt_parser = commands.add_parser("encrypt-file", help="encrypt a file with a password")
    encrypt_parser.add_argument("source")
    encrypt_parser.add_argument("destination")

    decrypt_parser = commands.add_parser("decrypt-file", help="decrypt a password-protected file")
    decrypt_parser.add_argument("source")
    decrypt_parser.add_argument("destination")

    hash_parser = commands.add_parser("hash", help="print or verify a file's SHA-256 digest")
    hash_parser.add_argument("file")
    hash_parser.add_argument(
        "--verify", metavar="HEXDIGEST", help="compare the file with this SHA-256 digest"
    )
    return parser


def _notice(text: str) -> None:
    print(f"notice: {text}", file=sys.stderr)


def _new_password(prompt: str) -> str:
    password = getpass.getpass(f"{prompt}: ")
    if password != getpass.getpass("Confirm password: "):
        raise AuthError("passwords do not match")
    return password


@contextlib.contextmanager
def _session(args: argparse.Namespace):
    password = getpass.getpass("Password: ")
    channel = client.connect(args.server, args.port, args.fp)
    try:
        yield channel, client.login(channel, args.user, password), password
    finally:
        channel.sock.close()


def _run_serve(args: argparse.Namespace) -> None:
    if not os.environ.get("SUITE_STORAGE_PASSWORD"):
        prompt = "Server storage password"
        os.environ["SUITE_STORAGE_PASSWORD"] = (
            getpass.getpass(f"{prompt}: ") if server.identity_exists() else _new_password(prompt)
        )
    server.serve(args.host, args.port)


def _run_register(args: argparse.Namespace) -> None:
    password = _new_password("New password (at least 8 characters)")
    channel = client.connect(args.server, args.port, args.fp)
    try:
        client.register(channel, args.user, password)
    finally:
        channel.sock.close()
    print(f"Registered {args.user}.")


def _run_send(args: argparse.Namespace) -> None:
    with _session(args) as (channel, token, password):
        client.send_message(
            channel, token, args.user, password, args.to, args.text, notify=_notice
        )
    print("Message sent.")


def _printable(text: str) -> str:
    return "\n    ".join(
        "".join(c if c.isprintable() or c == "\t" else repr(c)[1:-1] for c in line)
        for line in text.split("\n")
    )


def _run_inbox(args: argparse.Namespace) -> None:
    with _session(args) as (channel, token, password):
        messages = client.fetch(channel, token, args.user, password, notify=_notice)
        if not messages:
            print("Inbox is empty.")
        for message in messages:
            if message["verified"]:
                print(f'{message["from"]}: {_printable(message["text"])}')
                print(f'  [integrity OK] SHA-256 {message["sha256"]}')
            elif message["problem"] == "untrusted key":
                print(f'{message["from"]}: UNTRUSTED KEY')
                print("  [not verified] kept on the server until you trust the sender's key")
            else:
                print(f'{message["from"]}: TAMPERED')
                print("  [integrity FAILED] message rejected")
        sys.stdout.flush()
        client.acknowledge(
            channel, token, [m["id"] for m in messages if m["problem"] != "untrusted key"]
        )


def _run_files(args: argparse.Namespace) -> None:
    if args.command == "upload":
        with open(args.file, "rb") as file:
            data = file.read()
        name = args.name or os.path.basename(args.file)
        with _session(args) as (channel, token, _password):
            client.upload(channel, token, name, data)
        print(f"Uploaded {name}.")
    elif args.command == "download":
        with _session(args) as (channel, token, _password):
            data = client.download(channel, token, args.name)
        out = args.out
        if out is None:
            directory = os.path.join(
                os.environ.get("SUITE_DATA_DIR", "data"), "downloads", args.user
            )
            os.makedirs(directory, mode=0o700, exist_ok=True)
            out = os.path.join(directory, args.name)
        _write_atomic(out, data)
        print(f"Downloaded {args.name} to {out}.")
    else:
        with _session(args) as (channel, token, _password):
            names = client.list_files(channel, token)
        print("\n".join(names) if names else "No files stored.")


def _run_keys(args: argparse.Namespace) -> None:
    if args.key_command == "list":
        names = api.keystore_list(args.user)
        print("\n".join(names) if names else "No keys stored.")
    elif args.key_command == "fingerprint":
        private_pem = api.keystore_load(args.user, getpass.getpass("Password: "), client.KEY)
        print(api.fingerprint(api.public_from_private(private_pem)))
    elif args.key_command == "contacts":
        pins = known_keys.contacts(args.user)
        for contact, fingerprint in sorted(pins.items()):
            print(f"{contact}  {fingerprint}")
        if not pins:
            print("No trusted contacts yet.")
    elif args.key_command == "trust":
        known_keys.pin(args.user, args.contact, args.fingerprint)
        print(f"Trusted {args.contact}.")
    elif args.key_command == "rotate":
        with _session(args) as (channel, token, password):
            fingerprint = client.rotate_key(channel, token, args.user, password)
        print(f"Key rotated. New fingerprint: {fingerprint}")
    elif args.local_only:
        old = getpass.getpass("Current keystore password: ")
        api.keystore_load(args.user, old, client.KEY)
        api.keystore_change_password(args.user, old, _new_password("Account password"))
        print("Keystore password changed.")
    else:
        if not args.fp:
            raise ValueError("--fp is required unless --local-only is used")
        with _session(args) as (channel, token, password):
            new = _new_password("New password (at least 8 characters)")
            client.change_password(channel, token, args.user, password, new)
        print("Account and keystore password changed.")


def _run_hash(path: str, expected_hex: str | None) -> int:
    expected = None
    if expected_hex is not None:
        try:
            expected = bytes.fromhex(expected_hex)
        except ValueError:
            expected = b""
        if len(expected) != 32:
            raise ValueError("--verify needs a 64-character hexadecimal SHA-256 digest")
    with open(path, "rb") as file:
        data = file.read()
    if expected is None:
        print(api.sha256(data).hex())
        return 0
    if api.sha256_verify(data, expected):
        print("OK: SHA-256 digest matches.")
        return 0
    print(f"MISMATCH: file digest is {api.sha256(data).hex()}")
    return 1


def _run_file_encryption(source: str, destination: str) -> None:
    password = getpass.getpass("Password: ")
    with open(source, "rb") as file:
        plaintext = file.read()
    salt = os.urandom(SALT_LEN)
    key = api.derive_key(password, salt)
    _write_atomic(destination, salt + api.aes_encrypt(key, plaintext))


def _run_file_decryption(source: str, destination: str) -> None:
    password = getpass.getpass("Password: ")
    with open(source, "rb") as file:
        encrypted = file.read()
    if len(encrypted) < SALT_LEN + 28:
        raise IntegrityError("encrypted file is truncated")
    salt, blob = encrypted[:SALT_LEN], encrypted[SALT_LEN:]
    key = api.derive_key(password, salt)
    _write_atomic(destination, api.aes_decrypt(key, blob))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            _run_serve(args)
        elif args.command == "register":
            _run_register(args)
        elif args.command == "send":
            _run_send(args)
        elif args.command == "inbox":
            _run_inbox(args)
        elif args.command in {"upload", "download", "files"}:
            _run_files(args)
        elif args.command == "keys":
            _run_keys(args)
        elif args.command == "encrypt-file":
            _run_file_encryption(args.source, args.destination)
            print(f"Encrypted file written to {args.destination}.")
        elif args.command == "decrypt-file":
            _run_file_decryption(args.source, args.destination)
            print(f"Decrypted file written to {args.destination}.")
        elif args.command == "hash":
            return _run_hash(args.file, args.verify)
    except KeyboardInterrupt:
        return 130
    except EOFError:
        print("error: no password entered", file=sys.stderr)
        return 1
    except KeyError as exc:
        print(f"error: no key named {exc} in the local keystore", file=sys.stderr)
        return 1
    except (AuthError, CryptoError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())