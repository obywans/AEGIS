"""Gate 7: every rule has a positive, a negative and a false-positive test (docs/RULES.md)."""

import pytest

from aegis import detect
from aegis.collectors.linux import parse_auth_lines
from aegis.guide import KB
from aegis.models import CLASSIFICATIONS
from tests.conftest import snapshot

IP = "203.0.113.50"


def fails(n, ip=IP):
    return [f"sshd[9]: Failed password for invalid user u{i} from {ip} port 1 ssh2" for i in range(n)]


def ok_line(ip=IP, user="ana"):
    return f"sshd[9]: Accepted password for {user} from {ip} port 1 ssh2"


def proc(exe):
    return [{"pid": 77, "ppid": 1, "name": "x", "exe": exe, "cmdline": "", "user": "u", "started": 1}]


def listener(port, addr="0.0.0.0"):
    return snapshot()["listeners"] + [{"proto": "tcp", "addr": addr, "port": port, "pid": 9, "process": "nc"}]


def fstate(mode="0o644", sha="aa"):
    return {"sha256": sha, "mode": mode, "uid": 0, "size": 10}


LAUNCH = {"path": "/Library/LaunchAgents/com.example.updater.plist", "sha256": "aa", "uid": 0,
          "label": "com.example.updater", "program": "/Applications/Example.app/Contents/MacOS/updater"}
NEW_DAEMON = {**LAUNCH, "path": "/Library/LaunchDaemons/com.vendor.helper.plist", "sha256": "bb",
              "program": "/Library/PrivilegedHelperTools/com.vendor.helper"}
MAC_ON = {"firewall": "on", "filevault": "on", "sip": "on", "gatekeeper": "on"}
BASE = detect.make_baseline(snapshot(launch_items=[LAUNCH]))
UID0 = snapshot()["users"] + [{"name": "toor", "uid": 0, "shell": "/bin/sh"}]
CONN = [{"laddr": "10.0.0.2", "lport": 5, "raddr": "192.0.2.66", "rport": 443, "pid": 9, "process": "x"}]
DISK = {"cpu_percent": 1, "mem_percent": 1, "load": [0, 0, 0]}

# rule: (positive snapshot, negative snapshot, false-positive scenario, expectation for the FP scenario)
CASES = {
    "R-AUTH-001": (dict(auth_events=parse_auth_lines(fails(12))), dict(auth_events=parse_auth_lines(fails(4))),
                   dict(auth_events=parse_auth_lines(fails(4, "198.51.100.1") + fails(4, "198.51.100.2"))), "absent"),
    "R-AUTH-002": (dict(auth_events=parse_auth_lines(fails(12) + [ok_line()])),
                   dict(auth_events=parse_auth_lines(fails(12) + [ok_line("198.51.100.9")])),
                   dict(auth_events=parse_auth_lines(fails(5) + [ok_line()])), "suspicious-not-confirmed"),
    "R-PROC-001": (dict(processes=proc("/tmp/xmrig")), dict(processes=proc("/usr/bin/python3")),
                   dict(processes=proc("/tmp/installer-setup")), "suspicious-not-confirmed"),
    "R-PROC-002": (dict(processes=proc("/opt/app/bin (deleted)")), dict(processes=proc("/opt/app/bin")),
                   dict(processes=proc("/usr/lib/systemd/systemd-logind (deleted)")), "anomaly-low"),
    "R-NET-001": (dict(listeners=listener(4444)), dict(listeners=snapshot()["listeners"]),
                  dict(listeners=listener(8080, "127.0.0.1")), "low"),
    "R-NET-002": (dict(connections=CONN), dict(connections=[{**CONN[0], "raddr": "198.51.100.1"}]),
                  dict(connections=[{**CONN[0], "raddr": "192.0.2.67"}]), "absent"),
    "R-FIM-001": (dict(files={**snapshot()["files"], "/etc/passwd": fstate(sha="new")}), dict(),
                  dict(files={**snapshot()["files"], "/etc/passwd": fstate(sha="unreadable")}), "absent"),
    "R-ACC-001": (dict(users=UID0), dict(), dict(users=UID0), "absent-if-approved"),
    "R-ACC-002": (dict(empty_passwords=["guest"]), dict(empty_passwords=[]), dict(empty_passwords=[]), "absent"),
    "R-CFG-001": (dict(sshd={**snapshot()["sshd"], "permitrootlogin": "yes"}), dict(),
                  dict(sshd={**snapshot()["sshd"], "permitrootlogin": "without-password"}), "absent"),
    "R-CFG-002": (dict(sshd={**snapshot()["sshd"], "permitemptypasswords": "yes"}), dict(),
                  dict(sshd=None), "absent"),
    "R-CFG-003": (dict(files={**snapshot()["files"], "/etc/passwd": fstate("0o666")}), dict(),
                  dict(files={**snapshot()["files"], "/etc/hosts": fstate("0o666")}), "absent"),
    # a short command list with NOPASSWD is not a finding; an unreadable sudoers file (None) is not evidence
    "R-CFG-005": (dict(sudo_rules=[{"who": "ana", "file": "/etc/sudoers.d/90-ana", "rule": "ana ALL=(ALL) NOPASSWD: ALL"}]),
                  dict(sudo_rules=[]), dict(sudo_rules=None), "absent"),
    "R-VULN-001": (dict(updates={"manager": "apt", "total": 3, "security": 2, "security_packages": ["openssl"], "note": ""}),
                   dict(), dict(updates=None), "absent"),
    "R-RES-001": (dict(resources={**DISK, "disks": [{"mount": "/", "percent": 95}]}), dict(),
                  dict(resources={**DISK, "disks": [{"mount": "/", "percent": 89}]}), "absent"),
    # web folders: a file that can give away data; nothing found (or a collector that could not run) is not a finding
    "R-DATA-001": (dict(exposed_data=[{"path": "/var/www/html/.env", "kind": "secret", "size": 120, "mode": "0o644",
                                       "world_readable": True, "modified": 1}]),
                   dict(exposed_data=[]), dict(exposed_data=None), "absent"),
    # macOS: a protection that the tool reports as off; "unknown" (tool missing, no rights) is not evidence
    "R-CFG-004": (dict(macos_security={**MAC_ON, "firewall": "off"}), dict(macos_security=MAC_ON),
                  dict(macos_security={**MAC_ON, "firewall": "unknown"}), "absent"),
    # macOS: a vendor installer adds a helper daemon: reported, but as an anomaly, not as suspicious
    "R-PERS-001": (dict(launch_items=[LAUNCH, {**NEW_DAEMON, "program": "/private/tmp/.x/agent"}]),
                   dict(launch_items=[LAUNCH]), dict(launch_items=[LAUNCH, NEW_DAEMON]), "anomaly"),
}


def run(cfg, over, iocs=frozenset({"192.0.2.66"}), base=BASE):
    return [f for f in detect.run(snapshot(**over), base, cfg, set(iocs))]


def test_matrix_covers_every_rule():
    assert set(CASES) == set(KB)


@pytest.mark.parametrize("rule", sorted(CASES))
def test_positive(cfg, rule):
    hits = [f for f in run(cfg, CASES[rule][0]) if f.rule_id == rule]
    assert hits, rule
    for f in hits:
        assert f.evidence and 0 < f.confidence <= 1 and f.classification in CLASSIFICATIONS and f.attack is not None


@pytest.mark.parametrize("rule", sorted(CASES))
def test_negative(cfg, rule):
    assert not [f for f in run(cfg, CASES[rule][1]) if f.rule_id == rule]


@pytest.mark.parametrize("rule", sorted(CASES))
def test_false_positive_scenario(cfg, rule):
    over, expect = CASES[rule][2], CASES[rule][3]
    base = detect.make_baseline(snapshot(users=UID0)) if expect == "absent-if-approved" else BASE
    hits = [f for f in run(cfg, over, base=base) if f.rule_id == rule]
    if expect.startswith("absent"):
        assert not hits
    elif expect == "suspicious-not-confirmed":
        assert hits and all(f.classification == "suspicious" and f.confidence < 1 for f in hits)
    elif expect == "anomaly-low":
        assert hits and all(f.classification == "anomaly" and f.severity == "low" for f in hits)
    elif expect == "anomaly":
        assert hits and all(f.classification == "anomaly" and f.confidence <= 0.5 for f in hits)
    elif expect == "low":
        assert hits and all(f.severity == "low" for f in hits)
