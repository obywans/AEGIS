"""macOS collector. Same snapshot keys as the Linux collector, so the rules, guides and storage work unchanged.

All text read here comes from the observed system and is UNTRUSTED: values are validated or trimmed.
Nothing here changes the system and nothing leaves the computer: no command contacts a network service.
"""

from __future__ import annotations

import glob
import os
import platform
import plistlib
import re
import socket
import subprocess
import time

import psutil

from .exposed import exposed_data
from .linux import clean, file_state, parse_auth_lines, processes, sockets, sshd_config

MAX_PLIST = 1024 * 1024
LAUNCH_DIRS = ("/Library/LaunchDaemons", "/Library/LaunchAgents", "/Users/*/Library/LaunchAgents")
# Unified log: sshd writes the same text lines as on Linux ("Invalid user x from IP port N"), at the info
# level, so --info is required (seen on the GitHub macOS runner: without it the lines are missing)
LOG_CMD = ["/usr/bin/log", "show", "--last", "24h", "--info", "--style", "syslog", "--predicate", 'process BEGINSWITH "sshd"']
FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SOFTWARE_UPDATE = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
# psutil lists these as mounts, but they are internal APFS volumes, firmlinks or app sandboxes, not user disks
SKIP_FS = frozenset({"nullfs", "devfs", "autofs"})


def _run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, "LANG": "C"})
    except (OSError, subprocess.SubprocessError):
        return None


def auth_events(cfg) -> tuple[list[dict], str]:
    r = _run(LOG_CMD, timeout=120)
    if r is None or r.returncode != 0:
        return [], "unavailable"
    return parse_auth_lines(r.stdout.splitlines()[-50000:]), "unified-log"


def parse_dscl(uids: str, shells: str) -> list[dict]:
    """Output of 'dscl . -list /Users UniqueID' and '... UserShell' (one 'name value' pair per line)."""
    sh = {}
    for line in shells.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            sh[parts[0]] = parts[1].strip()
    users = []
    for line in uids.splitlines():
        parts = line.split()
        if len(parts) == 2 and re.fullmatch(r"-?\d{1,10}", parts[1]):
            users.append({"name": clean(parts[0], 64), "uid": int(parts[1]), "shell": clean(sh.get(parts[0], ""), 100)})
    return users


def accounts() -> tuple[list[dict], list[str]]:
    """macOS keeps accounts in Directory Services, not /etc/passwd. Password hashes are not readable here,
    so accounts without a password cannot be listed (R-ACC-002 does not apply on macOS)."""
    u = _run(["dscl", ".", "-list", "/Users", "UniqueID"])
    s = _run(["dscl", ".", "-list", "/Users", "UserShell"])
    if u is None or u.returncode != 0:
        return [], []
    return parse_dscl(u.stdout, s.stdout if s and s.returncode == 0 else ""), []


def parse_security(firewall: str, filevault: str, sip: str, gatekeeper: str) -> dict:
    """Map the text of the four built-in tools to on / off / unknown. Unknown never produces a finding."""
    def pick(text: str, on: tuple[str, ...], off: tuple[str, ...]) -> str:
        t = text.lower()
        if any(x in t for x in off):
            return "off"
        if any(x in t for x in on):
            return "on"
        return "unknown"
    return {"firewall": pick(firewall, ("enabled", "state = 1", "state = 2"), ("disabled", "state = 0")),
            "filevault": pick(filevault, ("filevault is on",), ("filevault is off",)),
            "sip": pick(sip, ("status: enabled",), ("status: disabled",)),
            "gatekeeper": pick(gatekeeper, ("assessments enabled",), ("assessments disabled",))}


def security_settings() -> dict:
    def out(cmd: list[str]) -> str:
        r = _run(cmd, timeout=30)
        return (r.stdout + r.stderr) if r else ""
    return parse_security(out([FIREWALL, "--getglobalstate"]), out(["fdesetup", "status"]),
                          out(["csrutil", "status"]), out(["spctl", "--status"]))


def launch_item(path: str) -> dict | None:
    """One LaunchAgent or LaunchDaemon. The plist is untrusted: size limit, parse errors tolerated."""
    st = file_state(path)
    if st is None:
        return None
    item = {"path": clean(path), "sha256": st["sha256"], "uid": st["uid"], "label": "", "program": ""}
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_PLIST + 1)
        if len(raw) > MAX_PLIST:
            raise ValueError("plist too large")
        d = plistlib.loads(raw)
        args = d.get("ProgramArguments") if isinstance(d, dict) else None
        prog = d.get("Program") if isinstance(d, dict) else None
        if not prog and isinstance(args, list) and args:
            prog = args[0]
        item["label"] = clean(d.get("Label", ""), 200) if isinstance(d, dict) else ""
        item["program"] = clean(prog or "", 300)
        if isinstance(args, list):
            item["arguments"] = clean(" ".join(str(a) for a in args[:20]), 500)
    except Exception:  # noqa: BLE001 - untrusted file: plistlib also raises ExpatError, OverflowError...
        item["label"] = "unreadable"
    return item


def launch_items(dirs=LAUNCH_DIRS) -> list[dict]:
    items = []
    for pattern in dirs:
        for d in sorted(glob.glob(pattern)):
            for path in sorted(glob.glob(os.path.join(d, "*.plist")))[:500]:
                it = launch_item(path)
                if it:
                    items.append(it)
    return items


def parse_updates(d: dict) -> dict:
    """Local cache of the last automatic check by macOS (no network). Apple does not mark which updates fix
    security issues; macOS updates usually do, so each recommended update counts."""
    rec = d.get("RecommendedUpdates") if isinstance(d, dict) else None
    names = []
    for u in rec if isinstance(rec, list) else []:
        if isinstance(u, dict):
            names.append(clean(f"{u.get('Display Name', '?')} {u.get('Display Version', '')}".strip(), 120))
    last = d.get("LastSuccessfulDate") if isinstance(d, dict) else None
    return {"manager": "softwareupdate", "total": len(names), "security": len(names), "security_packages": names[:50],
            "note": f"from the local cache of the last automatic check by macOS ({last or 'date unknown'}); "
                    "run 'softwareupdate -l' to refresh it"}


def pending_updates() -> dict | None:
    try:
        with open(SOFTWARE_UPDATE, "rb") as fh:
            return parse_updates(plistlib.load(fh))
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None


def disks(parts) -> list[dict]:
    out = []
    for part in parts:
        opts = part.opts.split(",")
        if part.fstype in SKIP_FS or "ro" in opts:
            continue  # sealed system volume, app sandboxes
        if "dontbrowse" in opts and part.mountpoint != "/System/Volumes/Data":
            continue  # internal APFS volumes (VM, Preboot, Update...): the Data volume holds the user's files
        try:
            out.append({"mount": part.mountpoint, "percent": psutil.disk_usage(part.mountpoint).percent})
        except OSError:
            pass
    return out


def host_info() -> dict:
    return {"hostname": clean(socket.gethostname(), 100), "os": "macos", "kernel": platform.release(),
            "distro": f"macOS {platform.mac_ver()[0] or 'unknown'}", "family": "darwin",
            "is_root": os.geteuid() == 0}


def collect(cfg) -> dict:
    t0 = time.time()
    events, auth_source = auth_events(cfg)
    listeners, conns = sockets()  # needs root on macOS; without root the scan is partial
    users, empty = accounts()
    snap = {
        "collected_at": t0,
        "host": host_info(),
        "resources": {"cpu_percent": psutil.cpu_percent(interval=0.5), "mem_percent": psutil.virtual_memory().percent,
                      "load": os.getloadavg(), "disks": disks(psutil.disk_partitions(all=False))},
        "processes": processes(),
        "listeners": listeners,
        "connections": conns,
        "auth_events": events,
        "auth_source": auth_source,
        "files": {p: file_state(p) for p in cfg.watch_paths},
        "users": users,
        "empty_passwords": empty,
        "sshd": sshd_config(),
        "updates": pending_updates(),
        "macos_security": security_settings(),
        "launch_items": launch_items(),
        "exposed_data": exposed_data(cfg.web_roots),
    }
    snap["collect_seconds"] = round(time.time() - t0, 2)
    return snap

