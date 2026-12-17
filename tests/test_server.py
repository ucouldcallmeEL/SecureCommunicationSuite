import os
import threading
from pathlib import Path

from securesuite import client, interfaces as api, server


def test_server_register_login_send_fetch_and_encrypted_upload(monkeypatch):
    monkeypatch.setenv("SUITE_STORAGE_PASSWORD", "server-storage-password")
    private_pem, public_pem = server.load_or_create_server_identity()
    listener = server.create_listener("127.0.0.1", 0)
    stop_event = threading.Event()
    worker = threading.Thread(
        target=server.serve_forever,
        args=(listener, stop_event, (private_pem, public_pem)),
        daemon=True,
    )
    worker.start()

    _host, port = listener.getsockname()
    fingerprint = api.fingerprint(public_pem)
    alice = client.connect("localhost", port, fingerprint)
    bob = client.connect("localhost", port, fingerprint)
    try:
        client.register(alice, "alice_demo", "alice-password")
        client.register(bob, "bobby_demo", "bobby-password")
        alice_token = client.login(alice, "alice_demo", "alice-password")
        bob_token = client.login(bob, "bobby_demo", "bobby-password")

        client.send_message(
            alice, alice_token, "alice_demo", "alice-password",
            "bobby_demo", "hello securely",
        )
        messages = client.fetch(bob, bob_token, "bobby_demo", "bobby-password")
        assert messages == [{
            "id": 1,
            "problem": None,
            "from": "alice_demo",
            "text": "hello securely",
            "verified": True,
            "sha256": api.sha256(b"hello securely").hex(),
        }]

        alice.send({
            "type": "UPLOAD_FILE",
            "token": alice_token,
            "name": "report.txt",
            "data": api.b64e(b"private upload"),
        })
        assert alice.recv()["type"] == "OK"
        stored_file = Path(os.environ["SUITE_DATA_DIR"]) / "files" / "alice_demo" / "report.txt.enc"
        assert stored_file.exists()
        assert b"private upload" not in stored_file.read_bytes()
    finally:
        alice.sock.close()
        bob.sock.close()
        stop_event.set()
        listener.close()
        worker.join(timeout=2)
    assert not worker.is_alive()
