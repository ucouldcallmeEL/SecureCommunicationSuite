"""
Contract tests. They pass on the dummies (so everyone can start on day 0) and
the SECURITY tests switch on automatically when a member's real module exists
(STUBS[group] becomes False). Run:  pytest -v
"""
import hashlib
import socket
import threading

import pytest

from securesuite import interfaces as api
from securesuite.interfaces import STUBS, AuthError, IntegrityError, b64d, b64e

needs_A = pytest.mark.skipif(STUBS["A"], reason="A's real code not in yet")
needs_B = pytest.mark.skipif(STUBS["B"], reason="B's real code not in yet")
needs_C = pytest.mark.skipif(STUBS["C"], reason="C's real code not in yet")
needs_D = pytest.mark.skipif(STUBS["D"], reason="D's real code not in yet")


# ------------------------------ A -------------------------------------------
def test_sha256_known_answer():
    assert api.sha256(b"abc").hex() == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_hmac_roundtrip():
    tag = api.hmac_sha256(b"k", b"msg")
    assert api.hmac_verify(b"k", b"msg", tag)
    assert not api.hmac_verify(b"k", b"msG", tag)


def test_aes_roundtrip():
    k = api.random_key()
    assert api.aes_decrypt(k, api.aes_encrypt(k, b"hello")) == b"hello"


def test_derive_key_deterministic():
    assert api.derive_key("pw", b"s" * 16) == api.derive_key("pw", b"s" * 16)
    assert len(api.derive_key("pw", b"s" * 16)) == 32


@needs_A
def test_aes_ciphertext_is_not_plaintext_and_nonce_is_fresh():
    k = api.random_key()
    c1, c2 = api.aes_encrypt(k, b"hello"), api.aes_encrypt(k, b"hello")
    assert b"hello" not in c1 and c1 != c2 and len(c1) == 12 + 16 + 5


@needs_A
def test_aes_tamper_wrong_key_wrong_aad():
    k = api.random_key()
    blob = bytearray(api.aes_encrypt(k, b"secret", aad=b"hdr"))
    blob[-1] ^= 1
    with pytest.raises(IntegrityError):
        api.aes_decrypt(k, bytes(blob), aad=b"hdr")
    good = api.aes_encrypt(k, b"secret", aad=b"hdr")
    with pytest.raises(IntegrityError):
        api.aes_decrypt(api.random_key(), good, aad=b"hdr")
    with pytest.raises(IntegrityError):
        api.aes_decrypt(k, good, aad=b"other")


@needs_A
def test_file_encryption_at_rest(tmp_path):
    src, enc, out = tmp_path / "a.txt", tmp_path / "a.enc", tmp_path / "a.out"
    src.write_bytes(b"top secret data")
    k = api.random_key()
    api.encrypt_file(k, str(src), str(enc))
    assert b"top secret" not in enc.read_bytes()
    api.decrypt_file(k, str(enc), str(out))
    assert out.read_bytes() == b"top secret data"


# ------------------------------ B -------------------------------------------
def test_wrap_unwrap_and_sign_verify():
    priv, pub = api.generate_keypair()
    k = api.random_key()
    assert api.unwrap_key(priv, api.wrap_key(pub, k)) == k
    sig = api.sign(priv, b"data")
    assert api.verify(pub, b"data", sig)
    assert not api.verify(pub, b"datA", sig)


def test_hybrid_roundtrip():
    a_priv, a_pub = api.generate_keypair()
    b_priv, b_pub = api.generate_keypair()
    env = api.hybrid_encrypt(b_pub, a_priv, b"hi bob")
    assert set(env) == {"wrapped_key", "blob", "sig"}
    assert api.hybrid_decrypt(b_priv, a_pub, env) == b"hi bob"


@needs_B
def test_real_pem_and_fingerprint():
    priv, pub = api.generate_keypair()
    assert pub.startswith(b"-----BEGIN") and priv.startswith(b"-----BEGIN")
    assert len(api.fingerprint(pub)) == 64


@needs_B
def test_hybrid_rejects_wrong_recipient_and_tamper():
    a_priv, a_pub = api.generate_keypair()
    b_priv, b_pub = api.generate_keypair()
    c_priv, c_pub = api.generate_keypair()
    env = api.hybrid_encrypt(b_pub, a_priv, b"hi")
    with pytest.raises(Exception):
        api.hybrid_decrypt(c_priv, a_pub, env)            # wrong recipient
    bad = dict(env, blob=b64e(b"x" + b64d(env["blob"])[1:]))
    with pytest.raises(IntegrityError):
        api.hybrid_decrypt(b_priv, a_pub, bad)            # tampered blob
    with pytest.raises(IntegrityError):
        api.hybrid_decrypt(b_priv, c_pub, env)            # wrong sender key


# ------------------------------ C -------------------------------------------
def _fresh(prefix):
    import os
    return prefix + os.urandom(3).hex()


def test_register_login_token():
    u = _fresh("alice")
    _, pub = api.generate_keypair()
    api.register(u, "pw123456", pub)
    tok = api.login(u, "pw123456")
    assert api.check_token(tok) == u
    assert api.get_public_key(u) == pub
    assert api.check_token("nope") is None


def test_login_rejects_bad_password_and_duplicate_user():
    u = _fresh("bob")
    _, pub = api.generate_keypair()
    api.register(u, "pw123456", pub)
    with pytest.raises(AuthError):
        api.login(u, "wrong")
    with pytest.raises(AuthError):
        api.register(u, "pw123456", pub)
    with pytest.raises(AuthError):
        api.login("ghost", "pw")


@needs_C
def test_register_rejects_short_password():
    _, public_pem = api.generate_keypair()
    with pytest.raises(AuthError):
        api.register(_fresh("short"), "short", public_pem)


def test_keystore_roundtrip_and_wrong_password():
    u = _fresh("carol")
    k = api.random_key()
    api.keystore_save(u, "pw", "session", k)
    assert api.keystore_load(u, "pw", "session") == k
    with pytest.raises((AuthError, IntegrityError)):
        api.keystore_load(u, "bad", "session")


# ------------------------------ D -------------------------------------------
def test_frame_roundtrip():
    s1, s2 = socket.socketpair()
    data = b"x" * 100000          # bigger than one recv()
    sender = threading.Thread(target=api.send_frame, args=(s1, data))
    sender.start()
    assert api.recv_frame(s2) == data
    sender.join()
    s1.close()
    s2.close()


def _handshake_pair(pinned=None):
    priv, pub = api.generate_keypair()
    s_client, s_server = socket.socketpair()
    out = {}

    def srv():
        out["ch"] = api.server_handshake(s_server, priv, pub)

    t = threading.Thread(target=srv)
    t.start()
    client = api.client_handshake(s_client, pinned or api.fingerprint(pub))
    t.join()
    return client, out["ch"]


def test_handshake_and_encrypted_json_channel():
    client, server = _handshake_pair()
    client.send({"type": "PING", "n": 1})
    assert server.recv() == {"type": "PING", "n": 1}
    server.send({"type": "PONG"})
    assert client.recv() == {"type": "PONG"}


def test_handshake_rejects_wrong_pinned_fingerprint():
    priv, pub = api.generate_keypair()
    s_client, s_server = socket.socketpair()
    threading.Thread(target=lambda: api.send_frame(s_server, pub), daemon=True).start()
    with pytest.raises(IntegrityError):
        api.client_handshake(s_client, "00" * 32)


def test_replay_is_rejected():
    client, server = _handshake_pair()
    client.send({"type": "A"})
    raw = api.recv_frame(server.sock)           # grab the encrypted frame
    api.send_frame(client.sock, raw)            # attacker replays it twice
    api.send_frame(client.sock, raw)
    assert server.recv() == {"type": "A"}
    with pytest.raises(IntegrityError):
        server.recv()


@needs_D
def test_reflected_client_frame_is_rejected():
    client, server = _handshake_pair()
    try:
        client.send({"type": "REQUEST"})
        raw = api.recv_frame(server.sock)
        api.send_frame(server.sock, raw)
        with pytest.raises(IntegrityError):
            client.recv()
    finally:
        client.sock.close()
        server.sock.close()


@needs_D
@needs_A
def test_wire_traffic_is_encrypted():
    client, server = _handshake_pair()
    client.send({"type": "SEND_MSG", "text": "plaintext-marker-xyz"})
    raw = api.recv_frame(server.sock)
    assert b"plaintext-marker-xyz" not in raw


# --------------------------- end to end -------------------------------------
def test_end_to_end_two_users_exchange_message():
    ua, ub = _fresh("ann"), _fresh("ben")
    a_priv, a_pub = api.generate_keypair()
    b_priv, b_pub = api.generate_keypair()
    api.register(ua, "alice-pass-123", a_pub)
    api.register(ub, "bobby-pass-123", b_pub)
    api.keystore_save(ua, "alice-pass-123", "rsa_private", a_priv)

    tok = api.login(ua, "alice-pass-123")
    assert api.check_token(tok) == ua
    priv = api.keystore_load(ua, "alice-pass-123", "rsa_private")
    env = api.hybrid_encrypt(api.get_public_key(ub), priv, b"meet at 5")

    client, server = _handshake_pair()          # transport protection
    client.send({"type": "SEND_MSG", "to": ub, "env": env})
    got = server.recv()
    assert api.hybrid_decrypt(b_priv, api.get_public_key(ua), got["env"]) == b"meet at 5"
