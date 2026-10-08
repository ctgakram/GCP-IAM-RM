"""Emulator-backed integration tests.

They run only when the emulators are up and their addresses are given via
SECMON_TEST_FIRESTORE_EMULATOR / SECMON_TEST_PUBSUB_EMULATOR (separate names, because
the unit-test fixture clears the standard *_EMULATOR_HOST variables). The easiest way is
scripts/run_integration_tests.ps1, which starts the emulators and sets these variables.
"""

import os
import socket
import threading
import time
import uuid

import pytest
import uvicorn

FIRESTORE = os.environ.get("SECMON_TEST_FIRESTORE_EMULATOR")
PUBSUB = os.environ.get("SECMON_TEST_PUBSUB_EMULATOR")
PROJECT = "secmon-it"


def pytest_collection_modifyitems(items):
    for item in items:
        if "integration" in str(item.fspath):
            item.add_marker(pytest.mark.emulator)


@pytest.fixture
def firestore_emulator(monkeypatch):
    if not FIRESTORE:
        pytest.skip("Firestore emulator not running (set SECMON_TEST_FIRESTORE_EMULATOR)")
    monkeypatch.setenv("FIRESTORE_EMULATOR_HOST", FIRESTORE)
    return FIRESTORE


@pytest.fixture
def pubsub_emulator(monkeypatch):
    if not PUBSUB:
        pytest.skip("Pub/Sub emulator not running (set SECMON_TEST_PUBSUB_EMULATOR)")
    monkeypatch.setenv("PUBSUB_EMULATOR_HOST", PUBSUB)
    return PUBSUB


@pytest.fixture
def unique():
    return uuid.uuid4().hex[:10]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def running_app():
    """Run a FastAPI app on a real local port (the Pub/Sub emulator must reach it over HTTP)."""
    servers = []

    def start(app) -> str:
        port = _free_port()
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        threading.Thread(target=server.run, daemon=True).start()
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        servers.append(server)
        return f"http://127.0.0.1:{port}"

    yield start
    for server in servers:
        server.should_exit = True


def wait_until(predicate, timeout=30.0, interval=0.25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False
