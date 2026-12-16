"""Real macOS check. Runs only on a disposable macOS machine as root (the GitHub Actions macOS runner):

    sudo -E env AEGIS_MAC_LAB=1 python -m pytest tests/lab/test_macos_lab.py

It creates real conditions, applies real defences (pf, SIGSTOP, quarantine, sshd on a copy of sshd_config),
proves them with real traffic and process state, rolls them back and checks the audit chain.
Do not run it on your own Mac: it writes to /Library/LaunchDaemons and changes pf.
"""

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

pytestmark = [pytest.mark.lab, pytest.mark.skipif(
    platform.system() != "Darwin" or os.environ.get("AEGIS_MAC_LAB") != "1" or os.geteuid() != 0,
    reason="disposable macOS runner only (root, AEGIS_MAC_LAB=1)")]
WORK = Path("/private/tmp/aegis-mac-lab")
PLIST = Path("/Library/LaunchDaemons/org.aegis.labtest.plist")
TARGET = "1.1.1.1"  # public resolver: the block is proven with real HTTPS traffic


def reachable() -> bool:
    return subprocess.run(["curl", "-sS", "--max-time", "8", "-o", "/dev/null", f"https://{TARGET}"],
                          capture_output=True).returncode == 0


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_macos_defensive_cycle(tmp_path):
    exe = str(Path(sys.executable).parent / "aegis")
    sshd = tmp_path / "sshd_config"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "hostkey")], check=True)
    sshd.write_text("PermitRootLogin yes\n" + Path("/etc/ssh/sshd_config").read_text()
                    + f"\nHostKey {tmp_path / 'hostkey'}\n")
    sshd_before = sha(sshd)
    env = {**os.environ, "AEGIS_HOME": str(tmp_path / "data"), "AEGIS_CONFIG": "/nonexistent",
           "AEGIS_SSHD_CONFIG": str(sshd)}

    def aegis(*args, ok=True):
        r = subprocess.run([exe, *args], capture_output=True, text=True, env=env, timeout=600)
        if ok and r.returncode:
            raise AssertionError(f"aegis {args} failed: {r.stdout}{r.stderr}")
        return r

    def j(*args):
        return json.loads(aegis(*args).stdout)

    miner = None
    try:
        # 1. first scan as root: complete view, baseline recorded (not approved)
        first = j("scan", "--json")["summary"]
        assert first["host"]["os"] == "macos" and not first["partial"] and first["baseline_created"]

        # 2. scenarios: a program in a temp folder, a new launch daemon that points to a temp folder
        WORK.mkdir(exist_ok=True)
        shutil.copy("/bin/sleep", WORK / "miner")
        miner = subprocess.Popen([str(WORK / "miner"), "600"])
        PLIST.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>org.aegis.labtest</string>
<key>ProgramArguments</key><array><string>{WORK / 'agent'}</string></array></dict></plist>
""")  # written, never loaded
        time.sleep(1)

        # 3. detection
        res = j("scan", "--json")
        rules: dict[str, list] = {}
        for f in res["findings"]:
            rules.setdefault(f["rule_id"], []).append(f)
        proc = next(f for f in rules.get("R-PROC-001", []) if f["entity"]["exe"] == str(WORK / "miner"))
        pers = next(f for f in rules.get("R-PERS-001", []) if f["entity"]["path"] == str(PLIST))
        assert pers["severity"] == "high" and pers["classification"] == "suspicious"
        for f in (proc, pers):
            g = j("guide", f["id"], "--lang", "es", "--format", "json")
            assert g["7_commands_os"] == "darwin" and len([k for k in g if k[0].isdigit()]) == 10

        # 4. defences: dry run changes nothing, then real ones
        assert "DRY RUN" in aegis("shield", "block-ip", TARGET).stdout and j("shield", "list") == []
        assert reachable(), "the runner has no network: the pf proof cannot run"
        a1 = j("shield", "block-ip", TARGET, "--confirm")
        assert a1["verified"] and not reachable(), a1  # real traffic is dropped by pf
        a2 = j("shield", "suspend", str(miner.pid), "--finding", proc["id"], "--confirm")
        assert a2["verified"] and psutil.Process(miner.pid).status() == psutil.STATUS_STOPPED
        a3 = j("shield", "quarantine", str(WORK / "miner"), "--finding", proc["id"], "--confirm")
        a4 = j("shield", "quarantine", str(PLIST), "--finding", pers["id"], "--confirm")
        assert a3["verified"] and a4["verified"] and not PLIST.exists() and not (WORK / "miner").exists()
        a5 = j("shield", "harden-sshd", "--confirm")
        assert a5["verified"] and sshd.read_text().startswith("# Set by A.E.G.I.S.")
        again = aegis("shield", "block-ip", TARGET, "--confirm", ok=False)
        assert again.returncode and "already blocked" in again.stderr
        for refused in (("quarantine", "/etc/hosts"), ("quarantine", "/private/etc/sudoers"), ("suspend", "1")):
            assert aegis("shield", *refused, "--confirm", ok=False).returncode != 0, refused
        assert j("verify", pers["id"])["status"] in ("mitigated", "resolved")

        # 5. rollback restores the real previous state
        for a in (a5, a4, a3, a2, a1):
            assert j("shield", "rollback", str(a["action_id"]))["status"] == "rolled-back"
        assert reachable() and PLIST.exists() and (WORK / "miner").exists() and sha(sshd) == sshd_before
        assert psutil.Process(miner.pid).status() != psutil.STATUS_STOPPED
        assert not list((tmp_path / "data" / "private" / "pf").glob("*.token"))  # pf reference released

        # 6. audit chain
        assert "OK" in aegis("audit", "--verify").stdout
        print("MAC-LAB-REPORT " + json.dumps({"detected": sorted(rules), "actions": 5, "rolled_back": 5}))
    finally:
        if miner:
            miner.kill()
        PLIST.unlink(missing_ok=True)
        shutil.rmtree(WORK, ignore_errors=True)


def test_macos_sshd_failures_reach_the_unified_log():
    """Evidence for R-AUTH-001 on macOS: do failed SSH logins appear in the unified log with their address?"""
    from aegis.collectors import macos
    diag = {"enable": subprocess.run(["launchctl", "enable", "system/com.openssh.sshd"], capture_output=True,
                                     text=True).stderr[-200:],
            "bootstrap": subprocess.run(["launchctl", "bootstrap", "system", "/System/Library/LaunchDaemons/ssh.plist"],
                                        capture_output=True, text=True).stderr[-200:]}
    try:
        time.sleep(2)
        diag["port22"] = subprocess.run(["lsof", "-nP", "-iTCP:22", "-sTCP:LISTEN"], capture_output=True, text=True).stdout[-300:]
        for i in range(6):
            r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5",
                                "-o", "UserKnownHostsFile=/dev/null", f"aegis-nouser{i}@127.0.0.1", "true"],
                               capture_output=True, text=True, timeout=30)
            diag["ssh_client"] = r.stderr[-300:]
        time.sleep(3)
        raw = subprocess.run(["/usr/bin/log", "show", "--last", "10m", "--style", "syslog", "--info", "--debug",
                              "--predicate", 'process BEGINSWITH "sshd"'], capture_output=True, text=True).stdout
        diag["sshd_log_tail"] = raw.splitlines()[-25:]
        lines = [ln for ln in raw.splitlines() if "aegis-nouser" in ln or "127.0.0.1" in ln]
        events, source = macos.auth_events(None)
        diag.update(matching=lines[:5], events=len(events), source=source)
        print("MAC-SSHD-LOG " + json.dumps(diag, indent=1))
        assert lines, "sshd wrote no line with the user or the address of the failed logins"
        assert any(e.get("ip") == "127.0.0.1" for e in events), lines[:3]
    finally:
        subprocess.run(["launchctl", "bootout", "system/com.openssh.sshd"], capture_output=True)
