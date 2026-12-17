import contextlib
import threading

import pytest

from securesuite import client, interfaces as api, server

ALICE, ALICE_PW = "alice_demo", "alice-password"
BOB, BOB_PW = "bobby_demo", "bobby-password"


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SUITE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SUITE_STORAGE_PASSWORD", "test-storage-password")


@contextlib.contextmanager
def running_server():
    identity = server.load_or_create_server_identity()
    listener = server.create_listener("127.0.0.1", 0)
    stop_event = threading.Event()
    worker = threading.Thread(
        target=server.serve_forever, args=(listener, stop_event, identity), daemon=True
    )
    worker.start()
    port, pin = listener.getsockname()[1], api.fingerprint(identity[1])
    channels = []

    def connect():
        channels.append(client.connect("127.0.0.1", port, pin))
        return channels[-1]

    try:
        yield connect
    finally:
        for channel in channels:
            channel.sock.close()
        stop_event.set()
        worker.join(timeout=2)
        listener.close()


@pytest.fixture
def two_users():
    with running_server() as connect:
        alice, bob = connect(), connect()
        client.register(alice, ALICE, ALICE_PW)
        client.register(bob, BOB, BOB_PW)
        yield (alice, client.login(alice, ALICE, ALICE_PW),
               bob, client.login(bob, BOB, BOB_PW))
