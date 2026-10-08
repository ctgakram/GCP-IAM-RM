import importlib

import pytest
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    ("module", "path"),
    [
        ("ingestion.main", "/health"),
        ("analyzer.main", "/health"),
        ("remediation.main", "/health"),
        ("api.main", "/api/health"),
    ],
)
def test_health_endpoints(module, path):
    app = importlib.import_module(module).app
    response = TestClient(app).get(path)
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == module.split(".")[0]
    assert body["remediation_enabled"] is False
    assert body["dry_run"] is True


def test_api_openapi_is_published_under_api_prefix():
    from api.main import app

    client = TestClient(app)
    assert client.get("/api/openapi.json").status_code == 200
    assert client.get("/openapi.json").status_code == 404
