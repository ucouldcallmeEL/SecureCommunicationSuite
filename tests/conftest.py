"""Every test gets its own empty data directory so real auth/keystore/server
code never touches (or depends on) files left over from earlier runs."""
import pytest


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SUITE_DATA_DIR", str(tmp_path))
