from fastapi.testclient import TestClient

from aegis import engine
from aegis.api import create_app
from aegis.collectors.linux import parse_auth_lines
from tests.conftest import snapshot

TOKEN = "test-token-123"


def client(cfg, store, monkeypatch):
    monkeypatch.setenv("AEGIS_TOKEN", TOKEN)
    return TestClient(create_app(cfg, store))


def seed(cfg, store):
    xss = "sshd[1]: Failed password for invalid user <script>alert(1)</script> from 203.0.113.5 port 1"
    engine.scan(cfg, store, "t", snap=snapshot(auth_events=parse_auth_lines([xss] * 6)))


def test_auth_required(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    assert c.get("/api/status").status_code == 401
    assert c.get("/", follow_redirects=False).status_code == 303
    assert c.get("/healthz").status_code == 200
    assert c.post("/login", data={"token": "wrong"}).text.count("✗") == 1


def test_dashboard_and_escaping(cfg, store, monkeypatch):
    seed(cfg, store)
    c = client(cfg, store, monkeypatch)
    r = c.post("/login", data={"token": TOKEN})
    assert r.status_code == 200 and "A.E.G.I.S." in r.text
    fid = store.findings("open")[0]["id"]
    page = c.get(f"/finding/{fid}?mode=expert").text
    assert "alert(1)" in page and "<script>" not in page  # rendered, but escaped
    assert "Content-Security-Policy" in c.get("/").headers
    c.get("/lang/es")
    assert "Centro de amenazas" in c.get("/threats").text
    assert c.post(f"/finding/{fid}/analyze", follow_redirects=False).status_code == 303
    assert c.get("/api/audit/verify", headers={"Authorization": f"Bearer {TOKEN}"}).json()["ok"]
    for path in ("/reports", "/reports?simple=0", "/audit", "/privacy"):
        assert c.get(path).status_code == 200


def test_cross_origin_post_blocked(cfg, store, monkeypatch):
    c = client(cfg, store, monkeypatch)
    c.post("/login", data={"token": TOKEN})
    assert c.post("/scan", headers={"Origin": "http://evil.example"}).status_code == 403
