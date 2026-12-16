"""Gate 1: regression tests for the confirmed security defects (see docs/ENGINEERING_REPORT.md).

Each test was written first as a proof of concept against v0.1.0 and failed there.
"""

import os
import stat
import sys
import threading

import pytest
from fastapi.testclient import TestClient

from aegis import api, engine, shield
from aegis.models import Evidence, Finding
from aegis.storage import Store
from tests.conftest import snapshot

TOKEN = "test-token-123"


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(shield, "_need_root", lambda: None)


# ---------- audit chain under concurrent writers (watch + web + CLI) ----------
def test_concurrent_audit_writers_do_not_fork_the_chain(tmp_path):
    db = tmp_path / "a.db"
    Store(db)

    def writer(n):
        s = Store(db)
        for i in range(150):
            s.audit(f"w{n}", "e", {"i": i})

    ts = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert Store(db).audit_verify() == (True, 600, None)


# ---------- shield: action is recorded before it runs ----------
def test_interrupted_action_leaves_a_pending_record(tmp_path, as_root, monkeypatch):
    s = Store(tmp_path / "a.db")
    plan = shield.plan_block_ip("203.0.113.7", allow_private=True)  # Python counts TEST-NET-3 as private
    monkeypatch.setitem(shield.PRECHECK, "block-ip", lambda p: None)

    def crash(p):
        raise KeyboardInterrupt  # machine or process stops in the middle of the change

    monkeypatch.setitem(shield.EXEC, "block-ip", crash)
    with pytest.raises(KeyboardInterrupt):
        shield.execute(s, plan, None, confirm=True, actor="t")
    assert [a["status"] for a in s.actions()] == ["pending"]


# ---------- quarantine: TOCTOU with an attacker-owned parent directory ----------
def _layout(tmp_path):
    evil, sysdir = tmp_path / "evil", tmp_path / "sys"
    evil.mkdir()
    sysdir.mkdir()
    (evil / "victim").write_bytes(b"malware")
    (sysdir / "victim").write_bytes(b"important system file")
    return evil, sysdir


def test_quarantine_refuses_parent_swapped_after_plan(tmp_path):
    evil, sysdir = _layout(tmp_path)
    plan = shield.plan_quarantine(str(evil / "victim"), tmp_path / "data")
    (evil / "victim").rename(tmp_path / "moved")
    evil.rename(tmp_path / "evil-old")
    (tmp_path / "evil").symlink_to(sysdir)  # attacker swaps the directory
    with pytest.raises(shield.ShieldError):
        shield.exec_quarantine(plan["params"])
    assert (sysdir / "victim").read_bytes() == b"important system file"


def test_quarantine_refuses_changed_file(tmp_path):
    evil, _ = _layout(tmp_path)
    plan = shield.plan_quarantine(str(evil / "victim"), tmp_path / "data")
    (evil / "victim").write_bytes(b"other content")
    with pytest.raises(shield.ShieldError):
        shield.exec_quarantine(plan["params"])
    assert (evil / "victim").exists()


def test_quarantine_restore_refuses_parent_swap(tmp_path):
    evil, sysdir = _layout(tmp_path)
    plan = shield.plan_quarantine(str(evil / "victim"), tmp_path / "data")
    shield.exec_quarantine(plan["params"])
    evil.rename(tmp_path / "evil-old")
    (tmp_path / "evil").symlink_to(sysdir)
    (sysdir / "victim").unlink()
    with pytest.raises(shield.ShieldError):
        shield.undo_quarantine(plan["params"])
    assert not (sysdir / "victim").exists()  # root did not write into the other directory


def test_quarantine_refuses_aegis_own_data(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "aegis.db").write_bytes(b"x")
    with pytest.raises(shield.ShieldError):
        shield.plan_quarantine(str(data / "aegis.db"), data)


def test_rollback_revalidates_stored_params(tmp_path, as_root):
    s = Store(tmp_path / "a.db")
    target = tmp_path / "target"
    target.write_text("keep")
    aid = s.add_action(None, "quarantine", {"path": str(tmp_path / "x"), "dest": str(target), "sha256": "0" * 64,
                                            "mode": 0o644, "uid": os.getuid(), "gid": os.getgid()}, "applied", {})
    with pytest.raises(shield.ShieldError):
        shield.rollback(s, aid, "t")
    assert target.read_text() == "keep"


# ---------- harden-sshd: tested before it goes live, refuses without sshd, keeps admin edits ----------
@pytest.fixture
def sshd_env(tmp_path, monkeypatch):
    conf = tmp_path / "sshd_config"
    conf.write_text("PermitRootLogin yes\nPort 22\n")
    conf.chmod(0o640)
    fake = tmp_path / "sshd"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setattr(shield, "SSHD", conf)
    monkeypatch.setattr(shield, "SSHD_BIN", str(fake), raising=False)
    monkeypatch.setattr(shield, "_reload_sshd", lambda: "reload skipped (test)")
    return conf, fake


def test_harden_sshd_refuses_without_sshd_binary(tmp_path, sshd_env, monkeypatch):
    monkeypatch.setattr(shield, "SSHD_BIN", None, raising=False)
    plan = shield.plan_harden_sshd(tmp_path / "data")
    with pytest.raises(shield.ShieldError):
        shield.exec_harden_sshd(plan["params"])
    assert sshd_env[0].read_text().startswith("PermitRootLogin yes")


def test_harden_sshd_rejected_config_never_reaches_live_file(tmp_path, sshd_env):
    conf, fake = sshd_env
    fake.write_text("#!/bin/sh\nexit 1\n")
    ino = conf.stat().st_ino
    plan = shield.plan_harden_sshd(tmp_path / "data")
    with pytest.raises(shield.ShieldError):
        shield.exec_harden_sshd(plan["params"])
    assert conf.stat().st_ino == ino and conf.read_text().startswith("PermitRootLogin yes")


def test_harden_sshd_apply_keeps_mode_and_rollback_respects_admin_edits(tmp_path, sshd_env):
    conf, _ = sshd_env
    plan = shield.plan_harden_sshd(tmp_path / "data")
    shield.exec_harden_sshd(plan["params"])
    assert shield.verify_harden_sshd(plan["params"])
    assert stat.S_IMODE(conf.stat().st_mode) == 0o640
    conf.write_text(conf.read_text() + "AllowUsers ana\n")  # admin edit after apply
    with pytest.raises(shield.ShieldError):
        shield.undo_harden_sshd(plan["params"])
    assert "AllowUsers ana" in conf.read_text()


# ---------- suspend: critical processes ----------
def test_suspend_refuses_own_ancestors():
    with pytest.raises(shield.ShieldError):
        shield.plan_suspend(os.getppid())


# ---------- dashboard ----------
def _client(cfg, store, monkeypatch):
    monkeypatch.setenv("AEGIS_TOKEN", TOKEN)
    c = TestClient(api.create_app(cfg, store))
    c.post("/login", data={"token": TOKEN})
    return c


def test_api_post_with_cookie_from_other_local_port_is_refused(cfg, store, monkeypatch):
    c = _client(cfg, store, monkeypatch)
    r = c.post("/api/scan", headers={"Origin": "http://127.0.0.1:9999"})
    assert r.status_code in (401, 403)


def test_lang_switch_is_not_an_open_redirect(cfg, store, monkeypatch):
    c = _client(cfg, store, monkeypatch)
    r = c.get("/lang/es", headers={"Referer": "https://evil.example/phish"}, follow_redirects=False)
    assert r.headers["location"] == "/"


def test_unknown_guide_language_is_not_a_server_error(cfg, store, monkeypatch):
    f = Finding("R-RES-001", "disk", "low", 0.9, "anomaly", {"mount": "/"}, [Evidence("r", {"x": 1})])
    store.upsert_findings([f], 1.0)
    c = _client(cfg, store, monkeypatch)
    r = c.get(f"/api/findings/{f.id}/guide?lang_=xx", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200


def test_token_file_is_private(cfg):
    tok = api.ensure_token(cfg)
    assert len(tok) >= 32 and stat.S_IMODE((cfg.data_dir / "token").stat().st_mode) == 0o600


def test_token_readable_by_group_in_shared_install(cfg):
    os.chmod(cfg.data_dir, 0o2770)
    api.ensure_token(cfg)
    assert stat.S_IMODE((cfg.data_dir / "token").stat().st_mode) == 0o640


# ---------- partial (non-root) scan must not close findings it cannot see ----------
def test_non_root_scan_does_not_resolve_findings(cfg, store):
    snap = snapshot(empty_passwords=["guest"])
    engine.scan(cfg, store, "t", snap=snap)
    fid = store.findings("open")[0]["id"]
    limited = snapshot(host={**snapshot()["host"], "is_root": False})
    summary, _ = engine.scan(cfg, store, "t", snap=limited)
    assert store.finding(fid)["status"] == "open" and summary["partial"]


def test_unprivileged_dashboard_only_queues_a_scan_for_the_root_monitor(cfg, store, monkeypatch):
    from aegis import cli
    monkeypatch.setattr(api.os, "geteuid", lambda: 1000)
    c = _client(cfg, store, monkeypatch)
    assert c.post("/scan", follow_redirects=False).status_code == 303
    r = c.post("/api/scan", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.json()["queued"] and store.pending_requests() == 2 and store.scans() == []
    real = engine.scan
    monkeypatch.setattr(cli.engine, "scan", lambda cfg, store, actor: real(cfg, store, actor, snap=snapshot()))
    assert cli.watch_tick(cfg, store, last=100.0, interval=300, now=110.0) == 100.0  # rate limit: not yet
    cli.watch_tick(cfg, store, last=100.0, interval=300, now=131.0)  # interval not reached: runs because of requests
    assert store.pending_requests() == 0 and len(store.scans()) == 1
    assert store.audit_rows(1)[0]["event"] == "scan.request.done"


@pytest.mark.skipif(sys.platform != "linux", reason="kernel threads exist only on Linux")
def test_suspend_refuses_kernel_threads():
    with pytest.raises(shield.ShieldError):
        shield.plan_suspend(2)
