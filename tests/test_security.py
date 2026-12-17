import hashlib
import os
import socket
import struct

import pytest

from conftest import ALICE, ALICE_PW, BOB, BOB_PW
from securesuite import auth, cli, client, interfaces as api
from securesuite.interfaces import IntegrityError, b64d, b64e


def _signed(private_pem, wrapped, blob):
    return {"wrapped_key": b64e(wrapped), "blob": b64e(blob),
            "sig": b64e(api.sign(private_pem, wrapped + blob))}


def _bad_envelope(kind, alice_priv, bob_pub):
    key = api.random_key()
    if kind == "junk wrapped key":
        return _signed(alice_priv, os.urandom(256), api.aes_encrypt(key, b"x"))
    if kind == "short AES key":
        return _signed(alice_priv, api.wrap_key(bob_pub, b"short"), api.aes_encrypt(key, b"x"))
    if kind == "not UTF-8":
        return api.hybrid_encrypt(bob_pub, alice_priv, b"\xff\xfe")
    if kind == "wrong digest":
        return _signed(alice_priv, api.wrap_key(bob_pub, key),
                       api.aes_encrypt(key, b"\x00" * 32 + b"x"))
    if kind == "flipped ciphertext":
        env = api.hybrid_encrypt(bob_pub, alice_priv, b"x")
        blob = bytearray(b64d(env["blob"]))
        blob[-1] ^= 1
        return dict(env, blob=b64e(bytes(blob)))
    if kind == "non-string fields":
        return {"wrapped_key": 1, "blob": 2, "sig": 3}
    return {}                    # "empty"


@pytest.mark.parametrize("kind", [
    "junk wrapped key", "short AES key", "not UTF-8", "wrong digest",
    "flipped ciphertext", "non-string fields", "empty",
])
def test_bad_message_does_not_destroy_inbox(two_users, kind):
    alice, alice_token, bob, bob_token = two_users
    alice_priv = api.keystore_load(ALICE, ALICE_PW, "rsa_private")
    env = _bad_envelope(kind, alice_priv, api.get_public_key(BOB))

    client.send_message(alice, alice_token, ALICE, ALICE_PW, BOB, "before")
    client._request(alice, {"type": "SEND_MSG", "token": alice_token, "to": BOB, "env": env})
    client.send_message(alice, alice_token, ALICE, ALICE_PW, BOB, "after")

    messages = client.fetch(bob, bob_token, BOB, BOB_PW)
    assert [m["text"] for m in messages] == ["before", "TAMPERED", "after"]
    assert [m["verified"] for m in messages] == [True, False, True]


def test_locked_keystore_does_not_drain_inbox(two_users):
    alice, alice_token, bob, bob_token = two_users
    client.send_message(alice, alice_token, ALICE, ALICE_PW, BOB, "still here")
    with pytest.raises(api.AuthError):
        client.fetch(bob, bob_token, BOB, "wrong-password")
    assert [m["text"] for m in client.fetch(bob, bob_token, BOB, BOB_PW)] == ["still here"]


def test_hash_functions_come_from_hashing_module():
    for name in ("sha256", "sha256_verify", "hmac_sha256", "hmac_verify"):
        assert getattr(api, name).__module__ == "securesuite.hashing"


def test_message_digest_is_checked_and_not_exposed():
    alice_priv, alice_pub = api.generate_keypair()
    bob_priv, bob_pub = api.generate_keypair()
    env = api.hybrid_encrypt(bob_pub, alice_priv, b"hi bob")
    assert set(env) == {"wrapped_key", "blob", "sig"}
    assert api.sha256(b"hi bob") not in b64d(env["blob"])

    # Valid signature and GCM tag, so only the SHA-256 check can reject this.
    key = api.random_key()
    forged = _signed(alice_priv, api.wrap_key(bob_pub, key),
                     api.aes_encrypt(key, api.sha256(b"hi bob") + b"hi eve"))
    with pytest.raises(IntegrityError, match="digest"):
        api.hybrid_decrypt(bob_priv, alice_pub, forged)


def test_cli_hash_verify(tmp_path, capsys):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"original")
    digest = hashlib.sha256(b"original").hexdigest()

    assert cli.main(["hash", str(path)]) == 0
    assert capsys.readouterr().out.strip() == digest
    assert cli.main(["hash", str(path), "--verify", digest.upper()]) == 0
    assert "OK" in capsys.readouterr().out

    path.write_bytes(b"modified")
    assert cli.main(["hash", str(path), "--verify", digest]) == 1
    assert "MISMATCH" in capsys.readouterr().out
    assert cli.main(["hash", str(path), "--verify", "not-hex"]) == 1
    assert "error:" in capsys.readouterr().err


def test_cli_inbox_shows_integrity_result(monkeypatch, capsys):
    digest = api.sha256(b"hi").hex()
    channel = type("Channel", (), {"sock": type("Sock", (), {"close": lambda self: None})()})()
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: BOB_PW)
    monkeypatch.setattr(client, "connect", lambda *args: channel)
    monkeypatch.setattr(client, "login", lambda *args: "token")
    monkeypatch.setattr(client, "fetch", lambda *args, **kwargs: [
        {"id": 1, "from": ALICE, "text": "hi\nbob: fake\x1b[2J", "verified": True,
         "sha256": digest, "problem": None},
        {"id": 2, "from": ALICE, "text": "TAMPERED", "verified": False,
         "sha256": None, "problem": "tampered"},
        {"id": 3, "from": ALICE, "text": "UNTRUSTED KEY", "verified": False,
         "sha256": None, "problem": "untrusted key"},
    ])
    acknowledged = []
    monkeypatch.setattr(client, "acknowledge", lambda _ch, _tok, ids: acknowledged.extend(ids))
    assert cli.main(["inbox", "--user", BOB, "--fp", "unused"]) == 0
    out = capsys.readouterr().out
    assert f"[integrity OK] SHA-256 {digest}" in out
    assert "[integrity FAILED]" in out
    assert "\nbob: fake" not in out and "\x1b" not in out   # cannot imitate other output
    assert acknowledged == [1, 2]                          # the untrusted one is kept


def test_expired_token_is_rejected(monkeypatch):
    api.register(ALICE, ALICE_PW, api.generate_keypair()[1])
    monkeypatch.setattr(auth, "_TOKEN_TTL_SECONDS", -1)
    assert api.check_token(api.login(ALICE, ALICE_PW)) is None


def test_oversized_frame_is_rejected_before_reading_it():
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.sendall(struct.pack(">I", api.MAX_FRAME + 1))
        with pytest.raises(ConnectionError, match="too large"):
            api.recv_frame(receiver)
        with pytest.raises(ValueError):
            api.send_frame(sender, b"x" * (api.MAX_FRAME + 1))


def test_cli_local_only_password_change(monkeypatch, capsys):
    api.keystore_save(ALICE, "old-password", client.KEY, api.generate_keypair()[0])
    answers = iter(["old-password", "new-password", "new-password"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    assert cli.main(["keys", "passwd", "--user", ALICE, "--local-only"]) == 0
    assert api.keystore_load(ALICE, "new-password", client.KEY)
