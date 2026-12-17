import pytest

from conftest import ALICE, ALICE_PW, BOB, BOB_PW, running_server
from securesuite import cli, client, inbox, interfaces as api
from securesuite.interfaces import AuthError, CryptoError, IntegrityError


def _send(channel, token, text):
    client.send_message(channel, token, ALICE, ALICE_PW, BOB, text)


def test_messages_survive_restart_until_acknowledged(tmp_path):
    with running_server() as connect:
        channel = connect()
        client.register(channel, ALICE, ALICE_PW)
        client.register(channel, BOB, BOB_PW)
        _send(channel, client.login(channel, ALICE, ALICE_PW), "plaintext-marker")
        client.fetch(channel, client.login(channel, BOB, BOB_PW), BOB, BOB_PW)  # no ack
    assert b"plaintext-marker" not in (tmp_path / "users.db").read_bytes()

    with running_server() as connect:
        channel = connect()
        token = client.login(channel, BOB, BOB_PW)
        (message,) = client.fetch(channel, token, BOB, BOB_PW)
        assert message["text"] == "plaintext-marker"
        client.acknowledge(channel, token, [message["id"]])
        assert client.fetch(channel, token, BOB, BOB_PW) == []


def test_user_cannot_acknowledge_someone_elses_message(two_users):
    alice, alice_token, bob, bob_token = two_users
    _send(alice, alice_token, "for bob")
    (message,) = client.fetch(bob, bob_token, BOB, BOB_PW)
    client.acknowledge(alice, alice_token, [message["id"]])
    assert len(client.fetch(bob, bob_token, BOB, BOB_PW)) == 1


def test_large_inbox_is_fetched_in_pages(two_users, monkeypatch):
    alice, alice_token, bob, bob_token = two_users
    monkeypatch.setattr(inbox, "MAX_PAGE", 3000)
    texts = [f"{i}:" + "x" * 900 for i in range(5)]
    for text in texts:
        _send(alice, alice_token, text)
    assert 0 < len(inbox.page(BOB, 0)) < 5
    assert [m["text"] for m in client.fetch(bob, bob_token, BOB, BOB_PW)] == texts


def test_unsendable_messages_are_refused(two_users, monkeypatch):
    alice, alice_token, bob, bob_token = two_users
    with pytest.raises(CryptoError, match="too large"):
        _send(alice, alice_token, "x" * inbox.MAX_ENVELOPE)
    with pytest.raises(CryptoError):             # would break every later fetch
        inbox.store(ALICE, BOB, {"blob": "\ud800"})
    with pytest.raises(AuthError):
        client.send_message(alice, alice_token, ALICE, ALICE_PW, "nobody", "hi")
    monkeypatch.setattr(inbox, "MAX_MESSAGES", 1)
    _send(alice, alice_token, "fits")
    with pytest.raises(CryptoError, match="full"):
        _send(alice, alice_token, "does not fit")
    assert [m["text"] for m in client.fetch(bob, bob_token, BOB, BOB_PW)] == ["fits"]


@pytest.mark.parametrize("bad", [-1, 2**63, True, "1", None])
def test_invalid_ids_do_not_break_the_connection(two_users, bad):
    alice, alice_token, _bob, _bob_token = two_users
    for request in ({"type": "FETCH", "after": bad}, {"type": "ACK", "ids": [bad]}):
        with pytest.raises(CryptoError):
            client._request(alice, dict(request, token=alice_token))
    assert client.list_files(alice, alice_token) == []


def test_files_round_trip_and_belong_to_their_owner(two_users, tmp_path):
    alice, alice_token, bob, bob_token = two_users
    client.upload(alice, alice_token, "report.txt", b"private upload")
    client.upload(alice, alice_token, "empty", b"")
    assert client.list_files(alice, alice_token) == ["empty", "report.txt"]
    assert client.download(alice, alice_token, "report.txt") == b"private upload"
    assert client.download(alice, alice_token, "empty") == b""
    stored = tmp_path / "files" / ALICE / "report.txt.enc"
    assert b"private upload" not in stored.read_bytes()

    assert client.list_files(bob, bob_token) == []
    with pytest.raises(CryptoError, match="no such file"):
        client.download(bob, bob_token, "report.txt")


@pytest.mark.parametrize("name", [f"../{ALICE}/report.txt", "..", "/etc/passwd", "a\\b"])
def test_file_names_cannot_leave_the_users_directory(two_users, name):
    alice, alice_token, bob, bob_token = two_users
    client.upload(alice, alice_token, "report.txt", b"private")
    with pytest.raises(CryptoError, match="invalid file name"):
        client.download(bob, bob_token, name)
    with pytest.raises(CryptoError, match="invalid file name"):
        client.upload(bob, bob_token, name, b"overwrite")


def test_modified_stored_file_is_rejected(two_users, tmp_path):
    alice, alice_token, _bob, _bob_token = two_users
    client.upload(alice, alice_token, "report.txt", b"private")
    stored = tmp_path / "files" / ALICE / "report.txt.enc"
    data = bytearray(stored.read_bytes())
    data[-1] ^= 1
    stored.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        client.download(alice, alice_token, "report.txt")


def test_oversized_upload_is_refused(two_users):
    alice, alice_token, _bob, _bob_token = two_users
    with pytest.raises(CryptoError, match="too large"):
        client.upload(alice, alice_token, "big", b"x" * (api.MAX_UPLOAD_SIZE + 1))


def test_cli_download_defaults_to_the_data_directory(two_users, monkeypatch, tmp_path):
    alice, alice_token, _bob, _bob_token = two_users
    client.upload(alice, alice_token, "report.txt", b"private")
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: ALICE_PW)
    monkeypatch.setattr(client, "connect", lambda *args: alice)
    command = ["download", "--user", ALICE, "--name", "report.txt", "--fp", "unused"]
    monkeypatch.setattr(alice, "sock", _KeepOpen(alice.sock))
    assert cli.main(command) == 0
    assert (tmp_path / "downloads" / ALICE / "report.txt").read_bytes() == b"private"
    assert cli.main([*command, "--out", str(tmp_path / "copy.txt")]) == 0
    assert (tmp_path / "copy.txt").read_bytes() == b"private"


class _KeepOpen:
    def __init__(self, sock):
        self._sock = sock

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def close(self):
        pass
