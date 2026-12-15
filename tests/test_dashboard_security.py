"""Gate 6: dashboard security."""

import time

from fastapi.testclient import TestClient

from aegis import api, engine
from aegis.models import Evidence, Finding
from tests.conftest import snapshot

TOKEN = "dashboard-test-token-0123456789"
PAGES = ("/", "/threats", "/reports", "/audit", "/privacy")


def client(cfg, store, monkeypatch, login=True):
    monkeypatch.setenv("AEGIS_TOKEN", TOKEN)
    app = api.create_app(cfg, store)
    c = TestClient(app)
    if login:
        c.post("/login", data={"token": TOKEN})
    return c


def test_cookie_holds_a_session_id_not_the_token(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    sid = c.cookies.get(api.COOKIE)
    assert sid and sid != TOKEN and c.get("/").status_code == 200


def test_logout_invalidates_the_session(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    sid = c.cookies.get(api.COOKIE)
    c.get("/logout")
    c.cookies.set(api.COOKIE, sid)  # replay the old cookie
    assert c.get("/", follow_redirects=False).status_code == 303


def test_session_expires(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    real = time.time
    monkeypatch.setattr(api.time, "time", lambda: real() + api.SESSION_TTL + 1)
    assert c.get("/", follow_redirects=False).status_code == 303


def test_login_attempts_are_limited(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch, login=False)
    for _ in range(api.LOGIN_MAX_FAILS):
        assert c.post("/login", data={"token": "wrong"}).status_code == 200
    assert c.post("/login", data={"token": TOKEN}).status_code == 429  # locked even with the right token
    assert store.audit_rows(1)[0]["event"] == "login.failed"


def test_security_headers_on_every_page(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    for p in PAGES + ("/login",):
        h = c.get(p).headers
        assert "default-src 'self'" in h["content-security-policy"] and "frame-ancestors 'none'" in h["content-security-policy"]
        assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
        assert h["cache-control"] == "no-store" and h["referrer-policy"] == "no-referrer"


def test_no_route_can_run_a_defensive_action(cfg, store, monkeypatch):
    app = api.create_app(cfg, store)
    writes = {(r.path, m) for r in app.routes for m in getattr(r, "methods", set()) if m not in ("GET", "HEAD")}
    assert writes == {("/login", "POST"), ("/scan", "POST"), ("/finding/{fid}/analyze", "POST"), ("/api/scan", "POST")}
    assert not any("shield" in getattr(r, "path", "") or "rollback" in getattr(r, "path", "") for r in app.routes)


def test_cross_site_and_cookie_only_api_writes_are_refused(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    assert c.post("/scan", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert c.post("/scan", headers={"Origin": "http://127.0.0.1:1"}).status_code == 403
    assert c.post("/api/scan").status_code == 401  # cookie alone is not enough for the API


def test_stored_markup_is_escaped_everywhere(cfg, store, monkeypatch):
    xss = '<script>alert("x")</script>'
    f = Finding("R-PROC-001", f"Program {xss}", "high", 0.6, "suspicious", {"pid": 7, "exe": f"/tmp/{xss}"},
                [Evidence("proc", {"exe": f"/tmp/{xss}"})])
    store.upsert_findings([f], time.time())
    store.save_analysis(f.id, {"source": "llm:x", "reason": xss, "what": xss, "why_suspicious": xss,
                               "possible_impact": xss, "hypotheses": [xss], "evidence_ids": []})
    c = client(cfg, store, monkeypatch)
    for p in (f"/finding/{f.id}?mode=expert", "/threats", "/"):
        body = c.get(p).text
        assert "<script>" not in body


def test_status_is_not_reassuring_after_a_partial_scan(cfg, store, monkeypatch):
    engine.scan(cfg, store, "t", snap=snapshot())
    engine.scan(cfg, store, "t", snap=snapshot(host={**snapshot()["host"], "is_root": False}))
    st = client(cfg, store, monkeypatch).get("/api/status", headers={"Authorization": f"Bearer {TOKEN}"}).json()
    assert st["limited"] and not st["baseline_approved"]
    assert "Limited view" in client(cfg, store, monkeypatch).get("/").text


def test_healthz_discloses_nothing(cfg, store, monkeypatch):
    assert client(cfg, store, monkeypatch, login=False).get("/healthz").json() == {"ok": True}
