import pytest

from common.config import Settings, get_settings

_ENV_VARS = [name.upper() for name in Settings.model_fields] + [
    "PUBSUB_EMULATOR_HOST",
    "FIRESTORE_EMULATOR_HOST",
]


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch, tmp_path):
    """Run every test with default settings, unaffected by the developer's env or .env file."""
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)  # no .env file here
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()
