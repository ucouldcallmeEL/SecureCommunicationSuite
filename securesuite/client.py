"""Client operations for the secure communication service."""

import socket

from . import interfaces as api
from .channel import SOCKET_TIMEOUT_SECONDS, SecureChannel
from .common import AuthError, CryptoError, IntegrityError, b64d, b64e


def connect(host: str, port: int, pinned_fp: str) -> SecureChannel:
    """Connect to the server and verify its pinned public-key fingerprint.

    Raises:
        IntegrityError: If the server identity does not match the pin.
        CryptoError: If the secure handshake fails.
        OSError: If the TCP connection cannot be established.
    """
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses.sort(key=lambda address: address[0] != socket.AF_INET)
    sock = None
    last_error = None
    for family, socktype, proto, _canonname, sockaddr in addresses:
        candidate = socket.socket(family, socktype, proto)
        candidate.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            candidate.connect(sockaddr)
        except OSError as exc:
            candidate.close()
            last_error = exc
            continue
        sock = candidate
        break
    if sock is None:
        if last_error is not None:
            raise last_error
        raise OSError(f"no addresses found for {host!r}")

    try:
        return api.client_handshake(sock, pinned_fp)
    except (OSError, CryptoError, ValueError):
        sock.close()
        raise


def _request(channel: SecureChannel, message: dict) -> dict:
    """Send one request and validate its response.

    Raises:
        AuthError: If the server rejects credentials or a session token.
        CryptoError: If the server rejects the request.
        IntegrityError: If the response is malformed or unexpected.
    """
    channel.send(message)
    response = channel.recv()
    if not isinstance(response, dict):
        raise IntegrityError("invalid server response")
    if response.get("type") == api.MSG_ERROR:
        error = response.get("error")
        reason = response.get("reason", "request failed")
        if error == "AuthError":
            raise AuthError(reason)
        if error == "IntegrityError":
            raise IntegrityError(reason)
        raise CryptoError(reason)
    if response.get("type") != api.MSG_OK:
        raise IntegrityError("unexpected server response")
    return response


def register(channel: SecureChannel, username: str, password: str) -> None:
    """Register a user and save the generated private key in the local keystore.

    Raises:
        AuthError: If registration is rejected.
        CryptoError: If key generation or local storage fails.
        OSError: If the local keystore cannot be written.
    """
    private_pem, public_pem = api.generate_keypair()
    _request(channel, {
        "type": api.MSG_REGISTER,
        "username": username,
        "password": password,
        "public_pem": b64e(public_pem),
    })
    api.keystore_save(username, password, "rsa_private", private_pem)


def login(channel: SecureChannel, username: str, password: str) -> str:
    """Authenticate and return the server-issued session token.

    Raises:
        AuthError: If the server rejects the credentials.
        IntegrityError: If the server response omits a valid token.
    """
    response = _request(channel, {
        "type": api.MSG_LOGIN,
        "username": username,
        "password": password,
    })
    token = response.get("token")
    if not isinstance(token, str):
        raise IntegrityError("server omitted the session token")
    return token


def _get_public_key(channel: SecureChannel, token: str, username: str) -> bytes:
    """Retrieve and decode a registered user's public key.

    Raises:
        AuthError: If the session or username is invalid.
        IntegrityError: If the returned key is malformed.
    """
    response = _request(channel, {
        "type": api.MSG_GET_PUBKEY,
        "token": token,
        "username": username,
    })
    try:
        return b64d(response["public_pem"])
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise IntegrityError("server returned an invalid public key") from exc


def send_message(
    channel: SecureChannel,
    token: str,
    me: str,
    password: str,
    to: str,
    text: str,
) -> None:
    """Encrypt, sign, and relay a message to another registered user.

    Raises:
        AuthError: If the session, recipient, or local keystore is invalid.
        CryptoError: If encryption or signing fails.
        IntegrityError: If a server response is invalid.
    """
    recipient_pub = _get_public_key(channel, token, to)
    private_pem = api.keystore_load(me, password, "rsa_private")
    envelope = api.hybrid_encrypt(recipient_pub, private_pem, text.encode("utf-8"))
    _request(channel, {
        "type": api.MSG_SEND,
        "token": token,
        "to": to,
        "env": envelope,
    })


def fetch(
    channel: SecureChannel, token: str, me: str, password: str
) -> list[dict[str, str]]:
    """Fetch inbox messages, reporting invalid signatures/tags as TAMPERED.

    Raises:
        AuthError: If the session, sender, or local keystore is invalid.
        CryptoError: If key unwrapping or decryption otherwise fails.
        IntegrityError: If the inbox response is malformed.
        UnicodeDecodeError: If an authenticated message is not UTF-8 text.
    """
    response = _request(channel, {"type": "FETCH", "token": token})
    messages = response.get("messages")
    if not isinstance(messages, list):
        raise IntegrityError("server returned an invalid inbox")
    private_pem = api.keystore_load(me, password, "rsa_private")
    result: list[dict[str, str]] = []
    for item in messages:
        if not isinstance(item, dict) or not isinstance(item.get("from"), str):
            raise IntegrityError("server returned an invalid inbox item")
        sender = item["from"]
        sender_pub = _get_public_key(channel, token, sender)
        try:
            plaintext = api.hybrid_decrypt(private_pem, sender_pub, item.get("env"))
        except IntegrityError:
            result.append({"from": sender, "text": "TAMPERED"})
        else:
            result.append({"from": sender, "text": plaintext.decode("utf-8")})
    return result