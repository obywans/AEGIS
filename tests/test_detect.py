from aegis import detect
from aegis.collectors.linux import parse_auth_lines, parse_sshd
from tests.conftest import snapshot

LINES = [f"Dec 15 10:00:{i:02d} lab sshd[9]: Failed password for invalid user admin from 203.0.113.50 port 4{i} ssh2"
         for i in range(12)]


def test_auth_parser_extracts_and_validates():
    ev = parse_auth_lines(LINES + [
        "Dec 15 sshd[9]: Accepted password for ana from 203.0.113.50 port 1 ssh2",
        "Dec 15 sshd[9]: Failed password for root from not-an-ip port 1 ssh2",
        "Dec 15 sshd[9]: Invalid user x\x1b[31m from 198.51.100.7 port 1",
    ])
    kinds = [e["kind"] for e in ev]
    assert kinds.count("failed") == 12 and kinds.count("accepted") == 1
    assert all(e["ip"] != "not-an-ip" for e in ev)
    assert all("\x1b" not in e["line"] for e in ev)


def test_clean_system_has_no_findings(cfg):
    snap = snapshot()
    base = detect.make_baseline(snap)
    assert detect.run(snap, base, cfg) == []


def test_bruteforce_and_success_after_failures(cfg):
    snap = snapshot(auth_events=parse_auth_lines(LINES + ["sshd[9]: Accepted password for ana from 203.0.113.50 port 1"]))
    rules = {f.rule_id: f for f in detect.run(snap, detect.make_baseline(snap), cfg)}
    assert rules["R-AUTH-001"].entity == {"ip": "203.0.113.50"}
    assert rules["R-AUTH-002"].severity == "critical"
    assert "T1110.001" in rules["R-AUTH-001"].attack
    # below threshold: no finding (false-positive control)
    few = snapshot(auth_events=parse_auth_lines(LINES[:3]))
    assert detect.run(few, detect.make_baseline(few), cfg) == []


def test_process_from_tmp_and_deleted(cfg):
    procs = [{"pid": 7, "ppid": 1, "name": "x", "exe": "/tmp/xmr", "cmdline": "", "user": "www", "started": 1},
             {"pid": 8, "ppid": 1, "name": "y", "exe": "/usr/bin/foo (deleted)", "cmdline": "", "user": "root", "started": 1}]
    snap = snapshot(processes=procs)
    got = {f.rule_id: f for f in detect.run(snap, detect.make_baseline(snapshot()), cfg)}
    assert got["R-PROC-001"].classification == "suspicious"
    assert got["R-PROC-002"].classification == "anomaly" and got["R-PROC-002"].confidence < 0.5


def test_baseline_changes(cfg):
    base = detect.make_baseline(snapshot())
    now = snapshot(
        listeners=snapshot()["listeners"] + [{"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "pid": 9, "process": "nc"}],
        files={**snapshot()["files"], "/etc/crontab": {"sha256": "cc", "mode": "0o644", "uid": 0, "size": 20},
               "/etc/ld.so.preload": {"sha256": "dd", "mode": "0o644", "uid": 0, "size": 5}},
        users=snapshot()["users"] + [{"name": "toor", "uid": 0, "shell": "/bin/sh"}],
    )
    got = {(f.rule_id, str(f.entity)) for f in detect.run(now, base, cfg)}
    assert ("R-NET-001", "{'listener': 'tcp/4444'}") in got
    assert ("R-FIM-001", "{'path': '/etc/crontab'}") in got
    assert ("R-FIM-001", "{'path': '/etc/ld.so.preload'}") in got
    assert ("R-ACC-001", "{'user': 'toor'}") in got


def test_config_findings(cfg):
    snap = snapshot(sshd={"permitrootlogin": "yes", "passwordauthentication": "yes", "permitemptypasswords": "yes"},
                    empty_passwords=["guest"],
                    updates={"manager": "apt", "total": 3, "security": 2, "security_packages": ["openssl"], "note": ""})
    rules = {f.rule_id for f in detect.run(snap, detect.make_baseline(snap), cfg)}
    assert {"R-CFG-001", "R-CFG-002", "R-ACC-002", "R-VULN-001"} <= rules


def test_sshd_parser_first_value_wins(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "10.conf").write_text("PermitRootLogin no\n")
    text = f"Include {tmp_path}/d/*.conf\nPermitRootLogin yes\nPasswordAuthentication=no\nMatch User x\nPermitEmptyPasswords yes\n"
    s = parse_sshd(text, tmp_path)
    assert s == {"permitrootlogin": "no", "passwordauthentication": "no", "permitemptypasswords": "no"}


def test_ioc_connection(cfg, tmp_path):
    f = tmp_path / "ioc.txt"
    f.write_text("# list\n192.0.2.66\nbad line\n")
    snap = snapshot(connections=[{"laddr": "10.0.0.2", "lport": 5555, "raddr": "192.0.2.66", "rport": 443, "pid": 9,
                                  "process": "x"}])
    out = detect.run(snap, detect.make_baseline(snap), cfg, detect.load_iocs(f))
    assert [x.rule_id for x in out] == ["R-NET-002"]
