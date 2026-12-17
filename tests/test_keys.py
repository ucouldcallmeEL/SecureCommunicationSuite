import json

import pytest

from conftest import ALICE, ALICE_PW, BOB, BOB_PW
from securesuite import asymmetric, auth, client, interfaces as api, known_keys, server
from securesuite.interfaces import AuthError, CryptoError, IntegrityError, UntrustedKeyError


def _send(channel, token, text, notify=lambda _t: None):
    client.send_message(channel, token, ALICE, ALICE_PW, BOB, text, notify=notify)


def _texts(channel, token):
    return [m["text"] for m in client.fetch(channel, token, BOB, BOB_PW)]


def _swap_key_on_server(username, public_pem):
    connection = auth._connect()
    with connection:
        connection.execute(
            "UPDATE users SET public_pem = ? WHERE username = ?", (public_pem, username)
        )
    connection.close()


def test_rotation_keeps_contacts_and_earlier_messages(two_users):
    alice, alice_token, bob, bob_token = two_users
    _send(alice, alice_token, "before")          # signed and encrypted with old keys
    before = known_keys.contacts(ALICE)[BOB]
    new_fingerprint = client.rotate_key(bob, bob_token, BOB, BOB_PW)
    client.rotate_key(alice, alice_token, ALICE, ALICE_PW)
    assert new_fingerprint == api.fingerprint(api.get_public_key(BOB)) != before

    notices = []
    _send(alice, alice_token, "after", notices.append)
    assert "rotated" in notices[0]
    assert known_keys.contacts(ALICE)[BOB] == new_fingerprint
    assert _texts(bob, bob_token) == ["before", "after"]
    assert [n.startswith("rsa_private.old.") for n in api.keystore_list(BOB)] == [False, True]


@pytest.mark.parametrize("server_accepted", [True, False])
def test_interrupted_rotation_recovers(two_users, monkeypatch, server_accepted):
    alice, alice_token, bob, bob_token = two_users
    real_request = client._request

    def drop_connection(channel, message):
        if message["type"] == "ROTATE_KEY":
            if server_accepted:
                real_request(channel, message)
            raise ConnectionError("connection lost")
        return real_request(channel, message)

    with monkeypatch.context() as patch:
        patch.setattr(client, "_request", drop_connection)
        with pytest.raises(ConnectionError):
            client.rotate_key(bob, bob_token, BOB, BOB_PW)
    _send(alice, alice_token, "still readable")
    assert _texts(bob, bob_token) == ["still readable"]
    assert (client.NEXT_KEY in api.keystore_list(BOB)) == (not server_accepted)
    client.rotate_key(bob, bob_token, BOB, BOB_PW)
    assert client.NEXT_KEY not in api.keystore_list(BOB)


def test_rotation_needs_the_old_key():
    old_priv, old_pub = api.generate_keypair()
    thief_priv, thief_pub = api.generate_keypair()
    api.register(BOB, BOB_PW, old_pub)
    forged = api.sign_rotation(BOB, thief_priv, thief_priv)
    other_user = api.sign_rotation(ALICE, old_priv, thief_priv)
    for signatures in (forged, other_user):
        with pytest.raises(CryptoError):
            api.rotate_public_key(BOB, thief_pub, *signatures)
    assert api.get_public_key(BOB) == old_pub


def test_send_refuses_a_substituted_key(two_users):
    alice, alice_token, bob, bob_token = two_users
    _send(alice, alice_token, "first contact")
    _swap_key_on_server(BOB, api.generate_keypair()[1])
    with pytest.raises(UntrustedKeyError):
        _send(alice, alice_token, "secret")
    assert _texts(bob, bob_token) == ["first contact"]


def test_fetch_keeps_messages_until_the_sender_key_is_trusted(two_users):
    alice, alice_token, bob, bob_token = two_users
    known_keys.pin(BOB, ALICE, "00" * 32)
    _send(alice, alice_token, "hello")
    (message,) = client.fetch(bob, bob_token, BOB, BOB_PW)
    assert (message["verified"], message["problem"]) == (False, "untrusted key")
    known_keys.pin(BOB, ALICE, api.fingerprint(api.get_public_key(ALICE)))
    assert _texts(bob, bob_token) == ["hello"]


def test_key_cannot_be_attached_to_the_start_of_a_history(two_users):
    alice, alice_token, _bob, _bob_token = two_users
    fake_priv, fake_pub = api.generate_keypair()
    bob_pub = api.get_public_key(BOB)
    statement = asymmetric._rotation_statement(BOB, fake_pub, bob_pub)
    signature = api.sign(fake_priv, statement)   # the server cannot sign as Bob
    connection = auth._connect()
    with connection:
        connection.execute(
            "INSERT INTO key_rotations(username, old_pem, old_sig, new_sig) VALUES (?, ?, ?, ?)",
            (BOB, fake_pub, signature, signature),
        )
    connection.close()
    with pytest.raises(UntrustedKeyError):
        _send(alice, alice_token, "secret")


def test_damaged_contact_file_is_an_error_not_a_fresh_start(tmp_path):
    known_keys.pin(ALICE, BOB, "ab" * 32)
    (tmp_path / "known_keys" / f"{ALICE}.json").write_text("{broken")
    with pytest.raises(CryptoError):
        known_keys.contacts(ALICE)


def test_password_change_covers_account_keystore_and_sessions(two_users):
    alice, alice_token, bob, bob_token = two_users
    other_session = client.login(bob, BOB, BOB_PW)
    with pytest.raises(AuthError):
        client.change_password(bob, bob_token, BOB, BOB_PW, "short")
    assert client.login(bob, BOB, BOB_PW)        # nothing changed

    client.change_password(bob, bob_token, BOB, BOB_PW, "new-password")
    with pytest.raises(AuthError):
        client.login(bob, BOB, BOB_PW)
    with pytest.raises(AuthError):
        api.keystore_load(BOB, BOB_PW, client.KEY)
    assert api.check_token(other_session) is None
    assert api.check_token(bob_token) == BOB
    _send(alice, alice_token, "hello")
    token = client.login(bob, BOB, "new-password")
    assert client.fetch(bob, token, BOB, "new-password")[0]["text"] == "hello"


def test_stolen_token_cannot_change_the_password(two_users):
    _alice, _alice_token, bob, bob_token = two_users
    with pytest.raises(AuthError):
        client._request(bob, {"type": "CHANGE_PASSWORD", "token": bob_token,
                              "old_password": "guess-guess", "new_password": "new-password"})
    assert client.login(bob, BOB, BOB_PW)


def test_tampered_keystore_is_rejected(tmp_path):
    api.keystore_save(ALICE, ALICE_PW, "k", b"secret key")
    path = tmp_path / "keystores" / f"{ALICE}.json"
    entries = json.loads(path.read_text())
    blob = bytearray(api.b64d(entries["k"]["blob"]))
    blob[-1] ^= 1
    entries["k"]["blob"] = api.b64e(bytes(blob))
    path.write_text(json.dumps(entries))
    with pytest.raises(IntegrityError):
        api.keystore_load(ALICE, ALICE_PW, "k")


def test_server_private_key_is_encrypted_at_rest(tmp_path, monkeypatch):
    private_pem, public_pem = server.load_or_create_server_identity()
    stored = (tmp_path / "server_priv.pem").read_bytes()
    assert stored.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert server.load_or_create_server_identity() == (private_pem, public_pem)

    monkeypatch.setenv("SUITE_STORAGE_PASSWORD", "wrong-password")
    with pytest.raises(AuthError):
        server.load_or_create_server_identity()
    (tmp_path / "keystores" / "server.json").unlink()   # leave only the PEM's own check
    with pytest.raises(AuthError):
        server.load_or_create_server_identity()
    monkeypatch.delenv("SUITE_STORAGE_PASSWORD")
    with pytest.raises(AuthError):
        server.load_or_create_server_identity()


def test_plaintext_server_key_is_upgraded_in_place(tmp_path):
    private_pem, public_pem = api.generate_keypair()
    (tmp_path / "server_priv.pem").write_bytes(private_pem)
    (tmp_path / "server_pub.pem").write_bytes(public_pem)
    assert server.load_or_create_server_identity() == (private_pem, public_pem)
    assert b"ENCRYPTED" in (tmp_path / "server_priv.pem").read_bytes()
    assert server.load_or_create_server_identity() == (private_pem, public_pem)


def test_usernames_cannot_collide_with_other_key_files():
    _, public_pem = api.generate_keypair()
    with pytest.raises(AuthError):
        api.register("Server", "pw123456", public_pem)
    api.register("carol", "pw123456", public_pem)
    with pytest.raises(AuthError):
        api.register("Carol", "pw123456", public_pem)
