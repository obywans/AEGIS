"""Gate 5: baseline management. First scan is a reference, not proof of a clean system."""

import os

import pytest

from aegis import engine
from aegis.collectors.linux import file_state
from tests.conftest import snapshot


def files(**over):
    return {**snapshot()["files"], **over}


def rules(findings):
    return {(f.rule_id, f.entity.get("path")) for f in findings}


def test_first_scan_records_unapproved_baseline(cfg, store):
    summary, _ = engine.scan(cfg, store, "t", snap=snapshot())
    assert summary["baseline_created"] and not summary["baseline_approved"]
    assert store.system_baseline()["approved"] is False
    assert [h["action"] for h in store.baseline_history()] == ["created"]


def test_legitimate_change_is_approved_without_disabling_protection(cfg, store):
    engine.scan(cfg, store, "t", snap=snapshot())
    changed = snapshot(files=files(**{"/etc/crontab": {"sha256": "new", "mode": "0o644", "uid": 0, "size": 11}}))
    _, f = engine.scan(cfg, store, "t", snap=changed)
    assert ("R-FIM-001", "/etc/crontab") in rules(f)
    diff = engine.baseline_diff(cfg, store, snap=changed)
    assert [(x["path"], x["change"]) for x in diff["files"]] == [("/etc/crontab", "modified")]
    engine.accept_baseline(cfg, store, "admin", snap=changed)
    _, f = engine.scan(cfg, store, "t", snap=changed)
    assert ("R-FIM-001", "/etc/crontab") not in rules(f)
    # protection still on: a later unauthorised change is detected
    later = snapshot(files=files(**{"/etc/crontab": {"sha256": "evil", "mode": "0o644", "uid": 0, "size": 12}}))
    assert ("R-FIM-001", "/etc/crontab") in rules(engine.scan(cfg, store, "t", snap=later)[1])
    assert [h["action"] for h in store.baseline_history()] == ["approved", "created"]
    assert store.system_baseline()["approved_by"] == "admin"


@pytest.mark.parametrize("state, change", [
    ({"sha256": "aa", "mode": "0o666", "uid": 0, "size": 10}, "modified"),   # permission change
    ({"sha256": "aa", "mode": "0o644", "uid": 1000, "size": 10}, "modified"),  # owner change
    ({"sha256": "zz", "mode": "0o644", "uid": 0, "size": 10}, "modified"),   # file replaced with other content
    (None, "deleted"),                                                        # missing file
])
def test_unauthorised_changes_are_detected(cfg, store, state, change):
    engine.scan(cfg, store, "t", snap=snapshot())
    _, f = engine.scan(cfg, store, "t", snap=snapshot(files=files(**{"/etc/passwd": state})))
    hit = [x for x in f if x.rule_id == "R-FIM-001" and x.entity["path"] == "/etc/passwd"]
    assert hit and hit[0].evidence[0].data["change"] == change


def test_symlink_retarget_changes_the_state(tmp_path):
    (tmp_path / "a").write_text("x")
    (tmp_path / "b").write_text("x")
    link = tmp_path / "preload"
    link.symlink_to(tmp_path / "a")
    before = file_state(str(link))
    link.unlink()
    link.symlink_to(tmp_path / "b")
    after = file_state(str(link))
    assert before != after and after["link"].endswith("/b")
    assert "link" not in file_state(str(tmp_path / "a"))  # regular files keep the 0.1 format


def test_damaged_baseline_is_reported_not_replaced(cfg, store):
    engine.scan(cfg, store, "t", snap=snapshot())
    store.db.execute("UPDATE baseline SET body='{broken' WHERE key='system'")
    store.db.commit()
    summary, f = engine.scan(cfg, store, "t", snap=snapshot(files=files(**{"/etc/passwd": None})))
    assert "damaged" in summary["baseline_error"] and not summary["baseline_created"]
    assert store.db.execute("SELECT body FROM baseline").fetchone()[0] == "{broken"  # kept for review
    assert store.audit_rows(5)[1]["event"] == "baseline.error"


def test_baseline_edited_outside_aegis_is_reported(cfg, store):
    engine.scan(cfg, store, "t", snap=snapshot())
    raw = store.db.execute("SELECT body FROM baseline").fetchone()[0].replace('"aa"', '"attacker"')
    store.db.execute("UPDATE baseline SET body=? WHERE key='system'", (raw,))
    store.db.commit()
    summary, _ = engine.scan(cfg, store, "t", snap=snapshot())
    assert "outside A.E.G.I.S." in summary["baseline_error"]


def test_partial_view_cannot_approve(cfg, store):
    with pytest.raises(PermissionError):
        engine.accept_baseline(cfg, store, "t", snap=snapshot(host={**snapshot()["host"], "is_root": False}))


def test_unreadable_file_is_not_reported_as_changed(cfg, store):
    engine.scan(cfg, store, "t", snap=snapshot())
    unread = {"sha256": "unreadable", "mode": "0o644", "uid": 0, "size": 10}
    _, f = engine.scan(cfg, store, "t", snap=snapshot(files=files(**{"/etc/passwd": unread})))
    assert ("R-FIM-001", "/etc/passwd") not in rules(f)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_new_listener_and_uid0_in_diff(cfg, store):
    engine.scan(cfg, store, "t", snap=snapshot())
    snap = snapshot(listeners=snapshot()["listeners"] + [{"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "pid": 9,
                                                           "process": "nc"}],
                    users=snapshot()["users"] + [{"name": "toor", "uid": 0, "shell": "/bin/sh"}])
    d = engine.baseline_diff(cfg, store, snap=snap)
    assert d["listeners_added"] == ["tcp/4444"] and d["uid0_added"] == ["toor"]
