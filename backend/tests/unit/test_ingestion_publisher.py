from common.config import Settings
from ingestion.publisher import LogOnlyPublisher, PubSubEventPublisher, build_publisher


def test_local_mode_without_emulator_uses_log_only_publisher():
    assert isinstance(build_publisher(Settings()), LogOnlyPublisher)


def test_emulator_or_lab_mode_uses_pubsub(monkeypatch):
    monkeypatch.setenv("PUBSUB_EMULATOR_HOST", "localhost:8085")
    assert isinstance(build_publisher(Settings()), PubSubEventPublisher)
