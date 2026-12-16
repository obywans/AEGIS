"""macOS support: parsers, rules, guides and pf block-ip. Fixtures are real outputs captured on macOS 27.3."""

import os
import platform
import plistlib
import subprocess
from collections import namedtuple

import pytest

from aegis import collectors, detect, guide, shield
from aegis.collectors import macos
from aegis.models import Evidence, Finding
from tests.conftest import snapshot

Part = namedtuple("Part", "device mountpoint fstype opts")
# psutil.disk_partitions() on a MacBook (macOS 27.3), unchanged
MAC_PARTS = [
    Part("/dev/disk3s1s1", "/", "apfs", "ro,local,rootfs,dovolfs,journaled,multilabel"),
    Part("/dev/disk3s6", "/System/Volumes/VM", "apfs", "rw,noexec,local,dovolfs,dontbrowse,journaled,multilabel,noatime"),
    Part("/dev/disk3s2", "/System/Volumes/Preboot", "apfs", "rw,local,dovolfs,dontbrowse,journaled,multilabel"),
    Part("/dev/disk3s4", "/System/Volumes/Update", "apfs", "rw,local,dovolfs,dontbrowse,journaled,multilabel"),
    Part("/dev/disk1s2", "/System/Volumes/xarts", "apfs", "rw,noexec,local,dovolfs,dontbrowse,journaled,multilabel,noatime"),
    Part("/dev/disk3s5", "/System/Volumes/Data", "apfs", "rw,local,dovolfs,dontbrowse,journaled,multilabel"),
    Part("/dev/disk3s3", "/Volumes/Recovery", "apfs", "rw,local,dovolfs,dontbrowse,journaled,multilabel"),
    Part("/Applications/Tapo.app/Wrapper", "/private/var/folders/md/cp5/X/E0FF", "nullfs", "ro,nosuid,local,dontbrowse,multilabel"),
    Part("/dev/disk5s1", "/Volumes/USB", "msdos", "rw,nosuid,local,noowners"),
]


def test_disks_keep_the_data_volume_and_external_disks_only(monkeypatch):
    Usage = namedtuple("Usage", "percent")
    monkeypatch.setattr(macos.psutil, "disk_usage", lambda m: Usage(99.0))
    assert [d["mount"] for d in macos.disks(MAC_PARTS)] == ["/System/Volumes/Data", "/Volumes/USB"]


# unified log lines from the GitHub macOS runner (failed SSH logins to 127.0.0.1), unchanged
RUNNER_SSHD = [
    "2026-12-16 02:45:50.675949+0000  localhost sshd-session[1739]: Invalid user aegis-nouser0 from 127.0.0.1 port 49177",
    "2026-12-16 02:45:50.702733+0000  localhost sshd-session[1739]: Connection closed by invalid user aegis-nouser0 "
    "127.0.0.1 port 49177 [preauth]",
    "2026-12-16 02:45:50.987579+0000  localhost sshd-session[1755]: (libsystem_info.dylib) "
    "[com.apple.network.libinfo:si_destination_compare] send failed: Invalid argument",
]


def test_unified_log_lines_parse_and_the_query_asks_for_info_level(monkeypatch):
    assert "--info" in macos.LOG_CMD
    run = subprocess.CompletedProcess(macos.LOG_CMD, 0, "\n".join(RUNNER_SSHD), "")
    monkeypatch.setattr(macos, "_run", lambda cmd, timeout=60: run)
    events, source = macos.auth_events(None)
    assert source == "unified-log" and events == [
        {"kind": "invalid", "user": "aegis-nouser0", "ip": "127.0.0.1", "line": RUNNER_SSHD[0]}]
    monkeypatch.setattr(macos, "_run", lambda cmd, timeout=60: None)
    assert macos.auth_events(None) == ([], "unavailable")


def test_dscl_accounts():
    uids = "_amavisd 83\nnobody -2\nroot 0\nleo 501\ngarbage line here\nbad x\n"
    shells = "root /bin/sh\nleo /bin/zsh\n"
    users = macos.parse_dscl(uids, shells)
    assert {u["name"]: u["uid"] for u in users} == {"_amavisd": 83, "nobody": -2, "root": 0, "leo": 501}
    assert next(u for u in users if u["name"] == "leo")["shell"] == "/bin/zsh"


def test_security_settings_from_real_tool_output():
    real = macos.parse_security("Firewall is disabled. (State = 0)", "FileVault is On.",
                                "System Integrity Protection status: enabled.", "assessments enabled")
    assert real == {"firewall": "off", "filevault": "on", "sip": "on", "gatekeeper": "on"}
    off = macos.parse_security("Firewall is enabled. (State = 1)", "FileVault is Off.",
                               "System Integrity Protection status: disabled.", "assessments disabled")
    assert off == {"firewall": "on", "filevault": "off", "sip": "off", "gatekeeper": "off"}
    # no rights or tool missing: unknown, never a finding
    assert set(macos.parse_security("", "", "command not found", "").values()) == {"unknown"}


def test_updates_from_the_local_cache_only():
    assert macos.parse_updates({"RecommendedUpdates": [], "LastSuccessfulDate": "2026-12-15"})["total"] == 0
    u = macos.parse_updates({"RecommendedUpdates": [{"Display Name": "macOS Tahoe", "Display Version": "27.3.1"},
                                                    "junk", 7]})
    assert u["total"] == u["security"] == 1 and u["security_packages"] == ["macOS Tahoe 27.3.1"]
    assert macos.parse_updates({"RecommendedUpdates": "not a list"})["total"] == 0


def _plist(path, data):
    path.write_bytes(plistlib.dumps(data))
    return str(path)


def test_launch_item_reads_label_and_program(tmp_path):
    p = _plist(tmp_path / "a.plist", {"Label": "com.x.agent", "ProgramArguments": ["/Users/x/.hidden/agent", "--run"]})
    it = macos.launch_item(p)
    assert it["label"] == "com.x.agent" and it["program"] == "/Users/x/.hidden/agent" and "--run" in it["arguments"]


@pytest.mark.parametrize("raw", [b"not a plist", b"<?xml version='1.0'?><plist><dict><key>", plistlib.dumps(["a"])])
def test_launch_item_survives_hostile_plists(tmp_path, raw):
    p = tmp_path / "bad.plist"
    p.write_bytes(raw)
    it = macos.launch_item(str(p))
    assert it is not None and it["program"] == ""


def test_launch_item_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(macos, "MAX_PLIST", 100)
    p = _plist(tmp_path / "big.plist", {"Label": "x" * 500})
    assert macos.launch_item(p)["label"] == "unreadable"


def test_launch_items_glob(tmp_path):
    (tmp_path / "LaunchDaemons").mkdir()
    _plist(tmp_path / "LaunchDaemons" / "a.plist", {"Label": "a", "Program": "/usr/bin/true"})
    (tmp_path / "LaunchDaemons" / "readme.txt").write_text("x")
    items = macos.launch_items((str(tmp_path / "LaunchDaemons"), str(tmp_path / "missing")))
    assert [i["label"] for i in items] == ["a"]


@pytest.mark.parametrize("exe,hit", [
    ("/private/tmp/xmrig", True), ("/private/var/tmp/x", True),
    ("/private/var/folders/md/cp5rn1md58x87vtt0b62qd4c0000gn/T/miner", True),
    ("/private/var/folders/md/cp5rn1md58x87vtt0b62qd4c0000gn/T/AppTranslocation/1A2B/d/App.app/Contents/MacOS/App", False),
    ("/Applications/Safari.app/Contents/MacOS/Safari", False),
])
def test_temp_folder_rule_knows_macos_paths(cfg, exe, hit):
    procs = [{"pid": 77, "ppid": 1, "name": "x", "exe": exe, "cmdline": "", "user": "u", "started": 1}]
    found = [f for f in detect.run(snapshot(processes=procs), None, cfg, set()) if f.rule_id == "R-PROC-001"]
    assert bool(found) is hit


def test_launch_items_need_a_baseline_and_join_the_diff(cfg):
    item = {"path": "/Library/LaunchDaemons/a.plist", "sha256": "aa", "uid": 0, "label": "a", "program": "/usr/bin/a"}
    snap = snapshot(launch_items=[item])
    assert not [f for f in detect.run(snap, None, cfg, set()) if f.rule_id == "R-PERS-001"]  # first scan: no noise
    base = detect.make_baseline(snap)
    changed = snapshot(launch_items=[{**item, "sha256": "bb"}])
    hits = [f for f in detect.run(changed, base, cfg, set()) if f.rule_id == "R-PERS-001"]
    assert hits and hits[0].attack == ["T1543.004"] and "changed" in hits[0].title
    diff = detect.baseline_diff(changed, base)
    assert diff["launch_items_changed"] == ["/Library/LaunchDaemons/a.plist"]
    assert "launch_items_added" not in detect.baseline_diff(snapshot(), detect.make_baseline(snapshot()))  # Linux


def test_macos_protection_off_findings(cfg):
    sec = {"firewall": "off", "filevault": "off", "sip": "off", "gatekeeper": "off"}
    hits = {f.entity["setting"]: f for f in detect.run(snapshot(macos_security=sec), None, cfg, set())
            if f.rule_id == "R-CFG-004"}
    assert set(hits) == set(sec) and hits["sip"].severity == "high" and hits["firewall"].severity == "low"


def test_shield_refuses_macos_system_paths(tmp_path):
    for path in ("/private/etc/hosts", "/private/var/db/dslocal/nodes/Default/users/root.plist",
                 "/private/var/root/.ssh/authorized_keys", "/System/Library/CoreServices/Finder.app"):
        with pytest.raises(shield.ShieldError):
            shield._check_target(path, tmp_path)
    assert {"WindowServer", "loginwindow", "launchd", "kernel_task"} <= shield.CRITICAL_NAMES


def F(rule, entity):
    return Finding(rule, "t", "high", 0.5, "suspicious", entity, [Evidence("x", {"a": 1})]).to_dict()


LINUX_ONLY = ("nft ", "apt-get", "dnf ", "/proc/", "systemctl", "usermod", "ss -", "sha256sum", "stat -c", "needrestart",
              "getent", "passwd -S", "passwd -l", "sed -i 's")


@pytest.mark.parametrize("rule", sorted(guide.KB))
def test_macos_guides_use_macos_commands(rule):
    ent = {"ip": "203.0.113.1", "user": "ana", "pid": 5, "exe": "/tmp/x", "path": "/etc/hosts", "mount": "/",
           "listener": "tcp/4444", "setting": "filevault"}
    g = guide.build(F(rule, ent), "en", "darwin")
    cmds = [s["command"] for s in g["6_steps"]] + [g["10_verification"]["command"], g["9_recovery"]]
    for c in cmds:
        assert not any(x in c for x in LINUX_ONLY), (rule, c)


def test_macos_guide_fills_protection_fix():
    g = guide.build(F("R-CFG-004", {"setting": "filevault"}), "es", "darwin")
    assert g["6_steps"][0]["command"] == "sudo fdesetup enable" and g["6_steps"][0]["impact"] == "high"
    assert "clave de recuperación" in g["6_steps"][0]["risk"]
    assert guide.build(F("R-VULN-001", {}), "en", "darwin")["6_steps"][0]["command"].startswith("softwareupdate")


def test_collect_dispatch(monkeypatch):
    monkeypatch.setattr(collectors.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(macos, "collect", lambda cfg: {"mac": True})
    assert collectors.collect(None) == {"mac": True}
    monkeypatch.setattr(collectors.platform, "system", lambda: "Windows")
    with pytest.raises(NotImplementedError, match="Linux and macOS"):
        collectors.collect(None)


@pytest.mark.skipif(platform.system() != "Darwin", reason="real macOS host only")
def test_real_macos_snapshot_is_complete_and_read_only(cfg):
    snap = macos.collect(cfg)
    linux_keys = set(snapshot()) | {"collect_seconds"}
    assert linux_keys <= set(snap) and {"macos_security", "launch_items"} <= set(snap)
    assert snap["host"]["os"] == "macos" and snap["host"]["family"] == "darwin"
    assert snap["processes"] and snap["users"] and any(u["uid"] == 0 for u in snap["users"])
    assert all(v in ("on", "off", "unknown") for v in snap["macos_security"].values())
    detect.run(snap, detect.make_baseline(snap), cfg, set())  # the rules accept a real macOS snapshot


# ---------- pf block-ip with a fake pfctl (the real one runs in tests/lab/test_macos_lab.py) ----------
class FakePf:
    def __init__(self, anchor_ok=True, enable_ok=True):
        self.anchor_ok, self.enable_ok = anchor_ok, enable_ok
        self.rules, self.table, self.tokens, self.calls = "", set(), set(), []

    def __call__(self, cmd, stdin=None):
        self.calls.append(cmd)
        a = cmd[1:]
        ok = subprocess.CompletedProcess(cmd, 0, "", "")
        if a == ["-s", "rules"]:
            return subprocess.CompletedProcess(cmd, 0, 'anchor "com.apple/*" all\n' if self.anchor_ok else "", "")
        if a == ["-s", "info"]:
            return subprocess.CompletedProcess(cmd, 0, f"Status: {'Enabled' if self.tokens else 'Disabled'}\n", "")
        if a[:2] == ["-a", shield.PF_ANCHOR] and a[2:] == ["-s", "rules"]:
            return subprocess.CompletedProcess(cmd, 0, self.rules, "")
        if a[2:] == ["-f", "-"]:
            self.rules = "block drop in quick from <aegis_block> to any\nblock drop out quick from any to <aegis_block>\n"
            return ok
        if a[2:5] == ["-t", shield.PF_TABLE, "-T"]:
            op, ip = a[5], a[6]
            if op == "add":
                self.table.add(ip)
            elif op == "delete":
                self.table.discard(ip)
            elif op == "test":
                hit = ip in self.table
                return subprocess.CompletedProcess(cmd, 0 if hit else 1, "", f"{int(hit)}/1 addresses match.\n")
            return ok
        if a == ["-E"]:
            if not self.enable_ok:
                return subprocess.CompletedProcess(cmd, 1, "", "pfctl: DIOCSTARTREF: Operation not permitted")
            self.tokens.add("18446744073709551")
            return subprocess.CompletedProcess(cmd, 0, "", "pf enabled\nToken : 18446744073709551\n")
        if a[0] == "-X":
            self.tokens.discard(a[1])
            return ok
        raise AssertionError(f"unexpected pfctl call {cmd}")


@pytest.fixture
def mac_pf(monkeypatch):
    monkeypatch.setattr(shield, "IS_MAC", True)
    monkeypatch.setattr(shield.shutil, "which", lambda name: "/sbin/pfctl" if name == "pfctl" else None)
    pf = FakePf()
    monkeypatch.setattr(shield, "_run", pf)
    return pf


def test_pf_plan_validate(mac_pf, tmp_path):
    with pytest.raises(shield.ShieldError, match="data folder"):
        shield.plan_block_ip("9.9.9.9")
    plan = shield.plan_block_ip("9.9.9.9", data_dir=tmp_path)
    p = plan["params"]
    assert p["set"] == "aegis_block" and p["token_file"].startswith(os.path.realpath(tmp_path))
    shield.validate_block_ip(p, tmp_path)
    for bad in ({**p, "token_file": "/etc/passwd"}, {**p, "set": "other"}, {**p, "ip": "9.9.9.09"}):
        with pytest.raises((shield.ShieldError, ValueError)):
            shield.validate_block_ip(bad, tmp_path)


def test_pf_apply_verify_rollback_releases_only_its_token(mac_pf, tmp_path):
    p = shield.plan_block_ip("9.9.9.9", data_dir=tmp_path)["params"]
    shield.precheck_block_ip(p)
    note = shield.exec_block_ip(p)
    assert "taken" in note and shield.verify_block_ip(p)
    assert open(p["token_file"]).read() == "18446744073709551"
    assert oct(os.stat(p["token_file"]).st_mode & 0o777) == "0o600"
    with pytest.raises(shield.ShieldError, match="already blocked"):
        shield.precheck_block_ip(p)
    assert "released" in shield.undo_block_ip(p)
    assert not shield.verify_block_ip(p) and not os.path.exists(p["token_file"])
    assert ["pfctl", "-d"] not in mac_pf.calls  # never switches pf off for other users of pf


def test_pf_refuses_when_the_anchor_is_not_evaluated(monkeypatch, mac_pf, tmp_path):
    mac_pf.anchor_ok = False
    p = shield.plan_block_ip("9.9.9.9", data_dir=tmp_path)["params"]
    with pytest.raises(shield.ShieldError, match="never edits /etc/pf.conf"):
        shield.precheck_block_ip(p)
    assert not mac_pf.table


def test_pf_enable_failure_leaves_no_half_block(mac_pf, tmp_path):
    mac_pf.enable_ok = False
    p = shield.plan_block_ip("9.9.9.9", data_dir=tmp_path)["params"]
    with pytest.raises(shield.ShieldError, match="pfctl -E"):
        shield.exec_block_ip(p)
    assert not mac_pf.table and not os.path.exists(p["token_file"])


def test_macos_sshd_needs_no_reload(monkeypatch):
    monkeypatch.setattr(shield, "IS_MAC", True)
    assert "launchd" in shield._reload_sshd() or "each new connection" in shield._reload_sshd()
