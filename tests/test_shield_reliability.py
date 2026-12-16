"""Gate 3: shield reliability. Each case checks the real file or process state, not only the return value."""

import os
import subprocess
import sys
import time

import psutil
import pytest

from aegis import shield
from aegis.storage import Store


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(shield, "_need_root", lambda: None)


@pytest.fixture
def s(tmp_path):
    (tmp_path / "data").mkdir()
    return Store(tmp_path / "data" / "aegis.db")


@pytest.fixture
def victim(tmp_path):
    d = tmp_path / "work"
    d.mkdir()
    p = d / "payload"
    p.write_bytes(b"malware sample")
    p.chmod(0o750)
    return p


def events(s):
    return [r["event"] for r in reversed(s.audit_rows(100))]


@pytest.fixture
def child():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    time.sleep(0.2)
    yield p
    p.kill()
    p.wait()


def test_full_quarantine_cycle_with_real_files(s, victim, as_root):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    res = shield.execute(s, plan, None, confirm=True, actor="t")
    assert res["verified"] and not victim.exists()
    q = shield.Path(plan["params"]["dest"])
    assert q.exists() and (q.stat().st_mode & 0o777) == 0o400
    shield.rollback(s, res["action_id"], "t")
    assert victim.read_bytes() == b"malware sample" and (victim.stat().st_mode & 0o777) == 0o750
    assert not q.exists()
    assert events(s) == ["shield.plan", "shield.start", "shield.applied", "shield.rollback"]


def test_dry_run_never_changes_anything(s, victim):
    before = victim.stat()
    res = shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=False, actor="t")
    assert res["dry_run"] and victim.stat() == before and s.actions() == []
    assert not (s.path.parent / "private" / "quarantine").exists()


def test_failure_before_execution_is_refused_and_audited(s, victim, as_root):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    victim.unlink()  # missing resource
    with pytest.raises(shield.ShieldError):
        shield.execute(s, plan, None, confirm=True, actor="t")
    assert s.actions() == [] and events(s)[-1] == "shield.refused"


def test_failure_during_execution_marks_failed(s, victim, as_root, monkeypatch):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    victim.write_bytes(b"changed after plan")  # changed resource: hash check fails inside exec
    with pytest.raises(shield.ShieldError):
        shield.execute(s, plan, None, confirm=True, actor="t")
    assert [a["status"] for a in s.actions()] == ["failed"] and victim.exists()
    assert list((s.path.parent / "private" / "quarantine").iterdir()) == []  # no partial copy left


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_partial_completion_rolls_back_the_copy(s, victim, as_root):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    victim.parent.chmod(0o555)  # unlink will fail after the copy
    try:
        with pytest.raises(shield.ShieldError):
            shield.execute(s, plan, None, confirm=True, actor="t")
    finally:
        victim.parent.chmod(0o755)
    assert victim.exists() and list((s.path.parent / "private" / "quarantine").iterdir()) == []


def test_failure_after_execution_is_recorded_as_unverified(s, victim, as_root, monkeypatch):
    monkeypatch.setitem(shield.VERIFY, "quarantine", lambda p: False)
    res = shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")
    assert res["verified"] is False and s.actions()[0]["verified"] == "fail"


def test_interrupted_machine_pending_action_can_roll_back(s, victim, as_root, monkeypatch):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    real = shield.EXEC["quarantine"]

    def power_loss(p):
        real(p)  # the change happened ...
        raise KeyboardInterrupt  # ... but the process died before the status update

    monkeypatch.setitem(shield.EXEC, "quarantine", power_loss)
    with pytest.raises(KeyboardInterrupt):
        shield.execute(s, plan, None, confirm=True, actor="t")
    a = s.actions()[0]
    assert a["status"] == "pending" and not victim.exists()
    shield.rollback(s, a["id"], "t")
    assert victim.read_bytes() == b"malware sample"


def test_concurrent_operation_is_refused(s, victim, as_root):
    import fcntl
    fd = os.open(shield._private(s.path.parent) / "shield.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with pytest.raises(shield.ShieldError, match="another shield operation"):
            shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")
    finally:
        os.close(fd)
    assert victim.exists()


def test_failed_rollback_keeps_state_and_is_audited(s, victim, as_root):
    res = shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")
    victim.write_bytes(b"new legitimate file with the same name")
    with pytest.raises(shield.ShieldError):
        shield.rollback(s, res["action_id"], "t")
    assert victim.read_bytes() == b"new legitimate file with the same name"
    assert s.action(res["action_id"])["status"] == "applied" and events(s)[-1] == "shield.rollback_failed"


def test_repeated_execution_and_double_rollback(s, victim, as_root):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    res = shield.execute(s, plan, None, confirm=True, actor="t")
    with pytest.raises(shield.ShieldError):
        shield.execute(s, plan, None, confirm=True, actor="t")  # same plan again: file is gone
    shield.rollback(s, res["action_id"], "t")
    with pytest.raises(shield.ShieldError):
        shield.rollback(s, res["action_id"], "t")
    assert [a["status"] for a in s.actions()] == ["failed", "rolled-back"] or \
        sorted(a["status"] for a in s.actions()) == ["rolled-back"]


def test_tampered_signature_is_refused(s, victim, as_root):
    res = shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")
    s.db.execute("UPDATE actions SET params=replace(params, 'payload', 'other') WHERE id=?", (res["action_id"],))
    s.db.commit()
    with pytest.raises(shield.ShieldError, match="signature"):
        shield.rollback(s, res["action_id"], "t")
    assert events(s)[-1] == "shield.rollback_refused"


def test_suspend_real_process_and_resume(s, child, as_root):
    plan = shield.plan_suspend(child.pid)
    res = shield.execute(s, plan, None, confirm=True, actor="t")
    assert res["verified"] and psutil.Process(child.pid).status() == psutil.STATUS_STOPPED
    with pytest.raises(shield.ShieldError, match="already stopped"):
        shield.execute(s, plan, None, confirm=True, actor="t")
    shield.rollback(s, res["action_id"], "t")
    time.sleep(0.1)
    assert psutil.Process(child.pid).status() != psutil.STATUS_STOPPED


def test_suspend_refuses_reused_pid(s, child, as_root):
    plan = shield.plan_suspend(child.pid)
    plan["params"]["create_time"] -= 100  # the pid now belongs to another program
    with pytest.raises(shield.ShieldError):
        shield.execute(s, plan, None, confirm=True, actor="t")
    assert psutil.Process(child.pid).status() != psutil.STATUS_STOPPED


def test_harden_sshd_is_idempotent(tmp_path, monkeypatch):
    conf = tmp_path / "sshd_config"
    conf.write_text("PermitRootLogin yes\n")
    fake = tmp_path / "sshd"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setattr(shield, "SSHD", conf)
    monkeypatch.setattr(shield, "SSHD_BIN", str(fake))
    monkeypatch.setattr(shield, "_reload_sshd", lambda: "")
    shield.exec_harden_sshd(shield.plan_harden_sshd(tmp_path / "d")["params"])
    with pytest.raises(shield.ShieldError, match="already"):
        shield.precheck_harden_sshd(shield.plan_harden_sshd(tmp_path / "d")["params"])
    assert conf.read_text().count("A.E.G.I.S.") == 1


def test_private_folder_symlink_from_dashboard_user_is_refused(s, victim, as_root, tmp_path):
    other = tmp_path / "attacker-dir"
    other.mkdir()
    (s.path.parent / "private").symlink_to(other)  # created by the group-writable dashboard user
    with pytest.raises(shield.ShieldError, match="real folder"):
        shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")
    assert victim.exists() and list(other.iterdir()) == []


def test_private_folder_with_group_access_is_refused(s, victim, as_root):
    (s.path.parent / "private").mkdir(mode=0o770)
    os.chmod(s.path.parent / "private", 0o770)
    with pytest.raises(shield.ShieldError, match="0700"):
        shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")


def test_readable_key_is_refused(s, victim, as_root):
    p = shield._private(s.path.parent) / "shield.key"
    p.write_text("known-by-attacker")
    p.chmod(0o644)
    with pytest.raises(shield.ShieldError, match="shield.key"):
        shield.execute(s, shield.plan_quarantine(str(victim), s.path.parent), None, confirm=True, actor="t")
    assert victim.exists()


def test_dry_run_does_not_create_private_folder(s, victim):
    plan = shield.plan_quarantine(str(victim), s.path.parent)
    shield.execute(s, plan, None, confirm=False, actor="t")
    assert not (s.path.parent / "private").exists() and victim.exists()
