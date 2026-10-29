"""REST API: authentication/authorization and every endpoint, on the built-in demo dataset."""

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import api.auth as auth
from api.main import app
from common.config import get_settings


@pytest.fixture
def local(monkeypatch):
    """Developer mode: demo data, fixed local admin identity."""
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("LOCAL_USER_EMAIL", "akramul.net@gmail.com")
    get_settings.cache_clear()
    return TestClient(app)


@pytest.fixture
def iap(monkeypatch):
    """IAP mode with signature verification stubbed: token text = email, 'bad' = invalid."""
    monkeypatch.setenv("AUTH_MODE", "iap")
    get_settings.cache_clear()

    def fake_verify(token, audience):
        if token == "bad":
            raise HTTPException(status_code=401, detail="invalid identity token")
        return token

    monkeypatch.setattr(auth, "verify_iap_jwt", fake_verify)
    monkeypatch.setattr(
        auth, "load_access", lambda _: {"admin@x.test": "admin", "viewer@x.test": "viewer"}
    )
    return TestClient(app)


def as_user(email):
    return {"x-goog-iap-jwt-assertion": email}


# --- authentication & authorization ------------------------------------------------------------


def test_health_needs_no_auth(iap):
    assert iap.get("/api/health").status_code == 200


@pytest.mark.parametrize(
    ("headers", "code"),
    [
        ({}, 401),
        (as_user("bad"), 401),
        (as_user("stranger@x.test"), 403),
        (as_user("viewer@x.test"), 200),
        (as_user("admin@x.test"), 200),
    ],
)
def test_read_access(iap, headers, code):
    assert iap.get("/api/findings", headers=headers).status_code == code


def test_viewer_cannot_change_state(iap):
    fid = iap.get("/api/findings", headers=as_user("viewer@x.test")).json()[0]["finding_id"]
    r = iap.post(
        f"/api/findings/{fid}/status",
        json={"status": "ACKNOWLEDGED"},
        headers=as_user("viewer@x.test"),
    )
    assert r.status_code == 403


def test_local_mode_is_refused_on_cloud_run(local, monkeypatch):
    monkeypatch.setenv("K_SERVICE", "secmon-api")
    assert local.get("/api/findings").status_code == 500


def test_security_headers(local):
    r = local.get("/api/findings")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"


# --- endpoints on demo data --------------------------------------------------------------------


def test_me(local):
    assert local.get("/api/me").json()["role"] == "admin"


def test_findings_list_sorted_and_filtered(local):
    items = local.get("/api/findings").json()
    assert len(items) == 16
    scores = [f["risk_score"] for f in items]
    assert scores == sorted(scores, reverse=True)
    crit = local.get("/api/findings", params={"severity": "CRITICAL"}).json()
    assert len(crit) == 3 and all(f["severity"] == "CRITICAL" for f in crit)
    assert local.get("/api/findings", params={"include_synthetic": "false"}).json() == []


def test_finding_detail_has_explanation(local):
    fid = local.get("/api/findings").json()[0]["finding_id"]
    detail = local.get(f"/api/findings/{fid}").json()
    assert detail["risk"]["primary_contributors"]
    assert set(detail["risk"]["components"]) >= {"privilege_severity", "contextual_factor"}
    assert detail["framework_mappings"] and detail["status_history"]
    assert local.get("/api/findings/does-not-exist").status_code == 404


def test_status_transitions(local):
    fid = local.get("/api/findings").json()[-1]["finding_id"]
    ok = local.post(
        f"/api/findings/{fid}/status", json={"status": "ACKNOWLEDGED", "note": "seen in demo"}
    )
    assert ok.status_code == 200 and ok.json()["status"] == "ACKNOWLEDGED"
    history = local.get(f"/api/findings/{fid}").json()["status_history"]
    assert history[-1]["by"] == "akramul.net@gmail.com" and history[-1]["note"] == "seen in demo"
    bad = local.post(f"/api/findings/{fid}/status", json={"status": "RESOLVED"})
    assert bad.status_code == 422  # RESOLVED is set by the system only
    back = local.post(f"/api/findings/{fid}/status", json={"status": "OPEN"})
    assert back.status_code == 200


def test_summary_identities_resources(local):
    s = local.get("/api/risk/summary").json()
    assert s["by_severity"] == {"CRITICAL": 3, "HIGH": 5, "MEDIUM": 8, "LOW": 0}
    assert s["exposure"]["internet_exposed_ports"] == 1
    ids = local.get("/api/identities").json()
    assert ids[0]["risk_score"] >= ids[-1]["risk_score"] and ids[0]["open_findings"] >= 1
    res = local.get("/api/resources").json()
    assert {"environment", "sensitivity", "rules"} <= set(res[0])


def test_rules_events_trends_analytics_settings(local):
    rules = local.get("/api/rules").json()
    assert len(rules) == 10 and any(r["open_findings"] for r in rules)
    assert (
        local.get("/api/rules/STORAGE-001").json()["framework_mappings"][0]["control_id"] == "5.1"
    )
    assert local.get("/api/rules/NOPE").status_code == 404
    assert len(local.get("/api/events", params={"limit": 5}).json()) == 5
    trend = local.get("/api/risk/trends", params={"days": 14}).json()
    assert len(trend) == 14 and {"CRITICAL", "avg_context"} <= set(trend[0])
    latency = local.get("/api/analytics/latency").json()
    assert latency["SYNTHETIC"]["end_to_end"]["n"] == 15
    assert local.get("/api/analytics/accuracy").json()["events_evaluated"] == 0  # demo, unlabelled
    settings = local.get("/api/settings").json()
    assert settings["risk_model"]["weights"]["privilege_severity"] == 0.3
    assert {k: settings["remediation"][k] for k in ("enabled", "dry_run")} == {
        "enabled": False,
        "dry_run": True,
    }
    assert settings["remediation"]["policy"]["require_approval"] is True
    records = local.get("/api/remediations").json()  # demo: real proposer + dry run
    assert records and all(r["rule_id"] == "STORAGE-001" and r["synthetic"] for r in records)
    assert local.post("/api/remediations/x/approve").status_code == 404


def test_openapi_lists_brief_endpoints(local):
    paths = set(local.get("/api/openapi.json").json()["paths"])
    for p in [
        "/api/health",
        "/api/findings",
        "/api/findings/{finding_id}",
        "/api/events",
        "/api/identities",
        "/api/resources",
        "/api/rules",
        "/api/rules/{rule_id}",
        "/api/risk/summary",
        "/api/risk/trends",
        "/api/remediations",
        "/api/remediations/{remediation_id}/approve",
        "/api/analytics/latency",
        "/api/analytics/accuracy",
    ]:
        assert p in paths, p
