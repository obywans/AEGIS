"""CLI commands end to end on a fake snapshot, knowledge sync with a fake network, and the real Linux collector."""

import json
import os
import sys

import pytest

from aegis import cli, engine
from aegis.knowledge import sources
from tests.conftest import snapshot

LINES = [f"sshd[9]: Failed password for invalid user u{i} from 203.0.113.50 port 1 ssh2" for i in range(12)]


@pytest.fixture
def home(tmp_path, monkeypatch):
    from aegis.collectors.linux import parse_auth_lines
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path))
    monkeypatch.setenv("AEGIS_CONFIG", str(tmp_path / "none.toml"))
    snap = snapshot(auth_events=parse_auth_lines(LINES), empty_passwords=["guest"])
    monkeypatch.setattr(engine, "collect", lambda cfg: snap)
    return tmp_path


def run(capsys, *args, code=None):
    if code is None:
        cli.main(list(args))
    else:
        with pytest.raises(SystemExit) as e:
            cli.main(list(args))
        assert e.value.code == code or (code == "msg" and isinstance(e.value.code, str))
    return capsys.readouterr().out


def test_cli_full_flow(home, capsys):
    out = run(capsys, "scan")
    assert "NOT approved" in out and "finding(s)" in out
    rows = json.loads(run(capsys, "findings", "--json"))
    fid = next(r["id"] for r in rows if r["rule_id"] == "R-AUTH-001")
    assert "Repeated failed SSH logins" in run(capsys, "findings")
    assert json.loads(run(capsys, "show", fid[:8]))["id"] == fid
    assert json.loads(run(capsys, "analyze", fid, "--lang", "es"))["source"] == "rules"
    assert "## 10." in run(capsys, "guide", fid, "--lang", "es")
    assert len(json.loads(run(capsys, "guide", fid, "--format", "json"))) >= 10
    assert json.loads(run(capsys, "verify", fid))["status"] in ("open", "mitigated")
    assert "dismissed" in run(capsys, "dismiss", fid, "--reason", "test")
    assert "NOT approved" in run(capsys, "baseline")
    assert json.loads(run(capsys, "baseline", "--diff"))["files"] == []
    assert "Baseline approved" in run(capsys, "baseline", "--accept")
    assert [h["action"] for h in json.loads(run(capsys, "baseline", "--history"))] == ["approved", "created"]
    assert "DRY RUN" in run(capsys, "shield", "block-ip", "198.51.100.20", "--allow-private")
    assert json.loads(run(capsys, "shield", "list")) == []
    run(capsys, "shield", "suspend", "1", code="msg")
    report = home / "r.md"
    assert "written" in run(capsys, "report", "--lang", "es", "--simple", "--out", str(report)) and report.exists()
    assert len(run(capsys, "audit", "--limit", "5").splitlines()) == 5
    assert "OK" in run(capsys, "audit", "--verify", code=0)
    assert run(capsys, "knowledge", "lookup", "CVE-2024-3094").strip() == "[]"


def test_cli_scan_json_and_unknown_finding(home, capsys):
    assert json.loads(run(capsys, "scan", "--json"))["summary"]["baseline_created"]
    run(capsys, "show", "f-doesnotexist", code="msg")


def test_cli_scan_file_without_clamav(home, capsys, monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    run(capsys, "scan-file", "/tmp/x", code="msg")


def test_cli_partial_scan_message(home, capsys, monkeypatch):
    monkeypatch.setattr(engine, "collect", lambda cfg: snapshot(host={**snapshot()["host"], "is_root": False}))
    assert "partial scan does not close findings" in run(capsys, "scan")
    run(capsys, "baseline", "--accept", code="msg")


def test_watch_tick_runs_when_due_only(home):
    from aegis.config import load
    from aegis.storage import Store
    cfg = load()
    store = Store(cfg.db_path)
    assert cli.watch_tick(cfg, store, last=0.0, interval=300, now=1000.0) == 1000.0
    assert cli.watch_tick(cfg, store, last=1000.0, interval=300, now=1100.0) == 1000.0  # nothing due


def test_watch_reports_errors_and_keeps_running(home, monkeypatch, capsys):
    calls = []

    def broken(cfg, store, actor):
        calls.append(1)
        raise RuntimeError("collector crashed")

    def sleep(s):
        if len(calls) >= 2:
            raise KeyboardInterrupt  # stop the endless loop after two failing rounds

    monkeypatch.setattr(cli.engine, "scan", broken)
    monkeypatch.setattr(cli.time, "sleep", sleep)
    clock = iter(range(10_000, 10_000_000, 1000))
    monkeypatch.setattr(cli.time, "time", lambda: float(next(clock)))
    cli.main(["watch", "--interval", "1"])
    assert len(calls) == 2 and "ERROR RuntimeError" in capsys.readouterr().err
    from aegis.config import load
    from aegis.storage import Store
    assert Store(load().db_path).audit_rows(1)[0]["event"] == "watch.error"


def test_knowledge_sync_sanitises_and_records_source(tmp_path, monkeypatch):
    kev = {"vulnerabilities": [{"cveID": "CVE-2099-1", "note": "x\x07" + "B" * 9000}, "junk", 5]}
    pages = [{"items": [{"id": "EUVD-1", "aliases": "CVE-2099-2"}], "total": 2},
             {"items": [{"id": "EUVD-2"}], "total": 2}]

    def fake_get(url):
        if "cisa" in url:
            return json.dumps(kev).encode()
        return json.dumps(pages.pop(0)).encode()

    monkeypatch.setattr(sources, "_get", fake_get)
    monkeypatch.setattr(sources.time, "sleep", lambda s: None)
    res = {r["source"]: r for r in sources.sync(tmp_path)}
    assert res["cisa-kev"]["count"] == 1 and res["euvd-exploited"]["count"] == 2
    assert len(res["cisa-kev"]["sha256"]) == 64 and res["cisa-kev"]["url"].startswith("https://")
    hit = sources.lookup(tmp_path, "cve-2099-1")[0]
    assert len(hit["record"]["note"]) == sources.MAX_TEXT and "\x07" not in hit["record"]["note"]
    assert sources.lookup(tmp_path, "CVE-2099-2")[0]["record"]["id"] == "EUVD-1"


def test_knowledge_sync_offline_is_reported_not_fatal(tmp_path, monkeypatch):
    def offline(url):
        raise OSError("network unreachable")

    monkeypatch.setattr(sources, "_get", offline)
    assert all(not r["ok"] and "unreachable" in r["error"] for r in sources.sync(tmp_path))
    (tmp_path / "knowledge" / "cisa-kev.json").write_text("{damaged")
    assert sources.lookup(tmp_path, "CVE-1") == []


@pytest.mark.skipif(sys.platform != "linux", reason="real Linux collector")
def test_real_linux_collector_snapshot_shape(tmp_path):
    from aegis.collectors import collect
    from aegis.config import Config, LLMConfig
    from aegis.storage import Store
    cfg = Config(data_dir=tmp_path, llm=LLMConfig(enabled=False), watch_paths=["/etc/hosts", "/nonexistent"])
    snap = collect(cfg)
    assert snap["host"]["os"] == "linux" and snap["processes"] and snap["resources"]["disks"]
    assert snap["files"]["/nonexistent"] is None and snap["files"]["/etc/hosts"]["sha256"]
    assert "root" in {u["name"] for u in snap["users"]}
    summary, _ = engine.scan(cfg, Store(tmp_path / "x.db"), "t", snap=snap)
    assert summary["counts"]["processes"] > 0


def test_disk_check_skips_read_only_image_mounts(monkeypatch):
    """Real Ubuntu host: every snap is a squashfs mount at 100 %; that is not a full disk."""
    from types import SimpleNamespace

    from aegis.collectors import linux
    parts = [SimpleNamespace(mountpoint="/", fstype="ext4"), SimpleNamespace(mountpoint="/snap/core24/1", fstype="squashfs"),
             SimpleNamespace(mountpoint="/media/cd", fstype="iso9660")]
    monkeypatch.setattr(linux.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(linux.psutil, "disk_usage", lambda m: SimpleNamespace(percent=100.0))
    monkeypatch.setattr(linux.psutil, "cpu_percent", lambda interval=None: 1.0)
    assert [d["mount"] for d in linux.resources()["disks"]] == ["/"]  # a full ext4 disk is still reported


def test_cli_without_rights_to_the_data_folder_gives_a_message_not_a_traceback(tmp_path, monkeypatch):
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    monkeypatch.setenv("AEGIS_HOME", str(locked / "aegis"))
    monkeypatch.setenv("AEGIS_CONFIG", str(tmp_path / "none.toml"))
    if os.geteuid() == 0:
        pytest.skip("root ignores the folder mode")
    with pytest.raises(SystemExit) as e:
        cli.main(["scan"])
    assert "sudo" in str(e.value) and "AEGIS_HOME" in str(e.value)
