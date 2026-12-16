"""AEGIS DETECT: deterministic rules over a snapshot. Every finding carries evidence and a confidence.

Rules never call an LLM and never act. They separate anomalies (unusual) from suspicious activity
(matches a known attack pattern); neither is presented as a confirmed attack.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from .models import Evidence, Finding

FIM_MAP = {  # path -> (severity, ATT&CK ids)
    "/root/.ssh/authorized_keys": ("high", ["T1098.004"]),
    "/etc/ld.so.preload": ("critical", ["T1574.006"]),
    "/etc/sudoers": ("high", ["T1548.003"]),
    "/etc/passwd": ("high", ["T1136.001"]),
    "/etc/shadow": ("high", ["T1136.001"]),
    "/etc/crontab": ("high", ["T1053.003"]),
    "/var/root/.ssh/authorized_keys": ("high", ["T1098.004"]),  # macOS root home
    "/etc/pam.d/sudo": ("high", ["T1556.003"]),
    "/etc/pam.d/sshd": ("high", ["T1556.003"]),
}
# Temporary folders. macOS: /tmp is /private/tmp; $TMPDIR is /private/var/folders/xx/yyyy/T/
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/")
# AppTranslocation: macOS itself runs downloaded apps from a random copy there (Gatekeeper path randomisation)
MAC_USER_TEMP = re.compile(r"^/private/var/folders/[^/]+/[^/]+/T/(?!AppTranslocation/)")
# macOS protections that are off: severity and ATT&CK ids (FileVault protects data at rest: no technique)
MAC_SETTINGS = {"sip": ("high", ["T1562.001"]), "gatekeeper": ("medium", ["T1553.001"]),
                "filevault": ("medium", []), "firewall": ("low", ["T1562.004"])}


def _sha(state) -> str | None:
    return state.get("sha256") if isinstance(state, dict) else None


def make_baseline(snap: dict) -> dict:
    base = {
        "files": snap["files"],
        "listeners": sorted({f"{x['proto']}/{x['port']}" for x in snap["listeners"]}),
        "uid0": sorted(u["name"] for u in snap["users"] if u["uid"] == 0),
        "created_at": snap["collected_at"],
    }
    if "launch_items" in snap:  # macOS only
        base["launch_items"] = {i["path"]: i["sha256"] for i in snap["launch_items"]}
    return base


def baseline_diff(snap: dict, base: dict) -> dict:
    """What changed since the reference state: input for a person who decides to approve or investigate."""
    files = []
    for path, now in snap["files"].items():
        before = base["files"].get(path, "not-in-baseline")
        if before != now:
            change = ("new-watch-path" if before == "not-in-baseline" else "created" if before is None
                      else "deleted" if now is None else "modified")
            files.append({"path": path, "change": change, "before": before, "after": now})
    cur = make_baseline(snap)
    return {"approved": base.get("approved"), "created_at": base.get("created_at"), "files": files,
            "listeners_added": sorted(set(cur["listeners"]) - set(base["listeners"])),
            "listeners_removed": sorted(set(base["listeners"]) - set(cur["listeners"])),
            "uid0_added": sorted(set(cur["uid0"]) - set(base["uid0"])),
            "uid0_removed": sorted(set(base["uid0"]) - set(cur["uid0"])),
            **_launch_diff(cur.get("launch_items"), base.get("launch_items"))}


def _launch_diff(now: dict | None, before: dict | None) -> dict:
    if now is None or before is None:
        return {}
    return {"launch_items_added": sorted(set(now) - set(before)),
            "launch_items_removed": sorted(set(before) - set(now)),
            "launch_items_changed": sorted(p for p in set(now) & set(before) if now[p] != before[p])}


def _auth(snap, cfg):
    fails, samples, accepted = defaultdict(int), defaultdict(list), defaultdict(list)
    for e in snap["auth_events"]:
        if e["kind"] in ("failed", "invalid"):
            fails[e["ip"]] += 1
            if len(samples[e["ip"]]) < 8:
                samples[e["ip"]].append(e)
        elif e["kind"] == "accepted":
            accepted[e["ip"]].append(e)
    th = cfg.bruteforce_threshold
    for ip, n in fails.items():
        if n < th:
            continue
        users = sorted({e["user"] for e in samples[ip]})
        ev = [Evidence(snap["auth_source"], {"ip": ip, "failed_attempts": n, "sample_users": users})]
        ev += list({x.id: x for x in (Evidence(snap["auth_source"], {"line": e["line"]}) for e in samples[ip])}.values())
        yield Finding("R-AUTH-001", f"Repeated failed SSH logins from {ip}",
                      "high" if n >= th * 10 else "medium", min(0.95, 0.5 + n / (th * 20)), "suspicious",
                      {"ip": ip}, ev, ["T1110.001", "T1021.004"])
        if accepted.get(ip):
            ok = accepted[ip][-1]
            ev2 = [Evidence(snap["auth_source"], {"ip": ip, "failed_attempts": n, "accepted_user": ok["user"]}),
                   Evidence(snap["auth_source"], {"line": ok["line"]})]
            yield Finding("R-AUTH-002", f"Successful SSH login from {ip} after {n} failures", "critical", 0.7,
                          "suspicious", {"ip": ip, "user": ok["user"]}, ev2, ["T1078", "T1110"])


def _processes(snap):
    for p in snap["processes"]:
        exe = p["exe"]
        if exe.startswith(TEMP_PREFIXES) or MAC_USER_TEMP.match(exe):
            # entity ignores " (deleted)" so the finding keeps its id after the file is quarantined
            yield Finding("R-PROC-001", f"Program running from a temporary folder: {exe}", "high", 0.6, "suspicious",
                          {"pid": p["pid"], "exe": exe.removesuffix(" (deleted)")}, [Evidence("proc", p)], ["T1036"])
        elif exe.endswith(" (deleted)"):
            system_bin = exe.startswith(("/usr/", "/bin/", "/sbin/", "/lib"))
            # After package upgrades, old system binaries show as deleted until restart: lower confidence.
            yield Finding("R-PROC-002", f"Program whose file was deleted is still running: {exe}",
                          "low" if system_bin else "medium", 0.3 if system_bin else 0.6,
                          "anomaly" if system_bin else "suspicious",
                          {"pid": p["pid"], "exe": exe}, [Evidence("proc", p)], ["T1070.004"])


def _listeners(snap, base):
    if not base:
        return
    known = set(base["listeners"])
    for x in snap["listeners"]:
        key = f"{x['proto']}/{x['port']}"
        if key in known:
            continue
        exposed = x["addr"] not in ("127.0.0.1", "::1") and not x["addr"].startswith("127.")
        yield Finding("R-NET-001", f"New listening port {key} ({x['process'] or 'unknown process'})",
                      "medium" if exposed else "low", 0.5, "anomaly", {"listener": key},
                      [Evidence("sockets", x)], ["T1571"])


def _iocs(snap, iocs):
    for c in snap["connections"]:
        if c["raddr"] in iocs:
            yield Finding("R-NET-002", f"Connection to a listed indicator {c['raddr']}", "high", 0.8, "suspicious",
                          {"ip": c["raddr"]}, [Evidence("sockets", c), Evidence("ioc", {"indicator": c["raddr"]})],
                          ["T1071"])


def _fim(snap, base):
    if not base:
        return
    for path, now in snap["files"].items():
        before = base["files"].get(path, "not-in-baseline")
        if before == "not-in-baseline" or before == now or "unreadable" in (_sha(before), _sha(now)):
            continue  # an unreadable file (scan without root) is not evidence of a change
        sev, attack = FIM_MAP.get(path, ("medium", ["T1565.001"]))
        change = "created" if before is None else "deleted" if now is None else "modified"
        yield Finding("R-FIM-001", f"Protected file {change}: {path}", sev, 0.9, "integrity", {"path": path},
                      [Evidence("fim", {"path": path, "change": change, "before": before, "after": now})], attack)


def _accounts(snap, base):
    allowed = set(base["uid0"]) if base else {"root"}
    for u in snap["users"]:
        if u["uid"] == 0 and u["name"] not in allowed:
            yield Finding("R-ACC-001", f"Extra administrator account with UID 0: {u['name']}", "critical", 0.8,
                          "suspicious", {"user": u["name"]}, [Evidence("/etc/passwd", u)], ["T1136.001"])
    for name in snap["empty_passwords"]:
        yield Finding("R-ACC-002", f"Account without a password: {name}", "high", 0.95, "misconfiguration",
                      {"user": name}, [Evidence("/etc/shadow", {"user": name, "password_field": "empty"})], ["T1078"])
    for path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers"):
        st = snap["files"].get(path)
        if st and int(st["mode"], 8) & 0o002:
            yield Finding("R-CFG-003", f"Sensitive file is writable by every user: {path}", "critical", 0.95,
                          "misconfiguration", {"path": path}, [Evidence("fim", {"path": path, **st})], ["T1136.001"])


def _sshd(snap):
    s = snap.get("sshd")
    if not s:
        return
    if s["permitrootlogin"] == "yes":
        yield Finding("R-CFG-001", "SSH allows direct root login with a password", "medium", 0.95, "misconfiguration",
                      {"setting": "PermitRootLogin"}, [Evidence("sshd_config", {"PermitRootLogin": "yes"})],
                      ["T1021.004", "T1110"])
    if s["permitemptypasswords"] == "yes":
        yield Finding("R-CFG-002", "SSH accepts empty passwords", "critical", 0.95, "misconfiguration",
                      {"setting": "PermitEmptyPasswords"}, [Evidence("sshd_config", {"PermitEmptyPasswords": "yes"})],
                      ["T1078"])


def _sudo(snap):
    for r in snap.get("sudo_rules") or []:
        yield Finding("R-CFG-005", f"Sudo gives root without a password to {r['who']}", "low", 0.9, "misconfiguration",
                      {"who": r["who"], "file": r["file"]}, [Evidence("sudoers", r)], ["T1548.003"])


def _macos_security(snap):
    for name, state in (snap.get("macos_security") or {}).items():
        if state != "off" or name not in MAC_SETTINGS:
            continue  # "unknown" is not evidence of anything
        sev, attack = MAC_SETTINGS[name]
        yield Finding("R-CFG-004", f"macOS protection is turned off: {name}", sev, 0.95, "misconfiguration",
                      {"setting": name}, [Evidence("macos_security", {"setting": name, "state": "off"})], attack)


def _launch_items(snap, base):
    known = (base or {}).get("launch_items")
    if known is None:  # no macOS baseline yet: every item would look new
        return
    for it in snap.get("launch_items") or []:
        before = known.get(it["path"], "not-in-baseline")
        if before == it["sha256"] or "unreadable" in (before, it["sha256"]):
            continue
        change = "new" if before == "not-in-baseline" else "changed"
        prog = it.get("program", "")
        risky = prog.startswith(TEMP_PREFIXES) or bool(MAC_USER_TEMP.match(prog)) or "/." in prog
        daemon = it["path"].startswith("/Library/LaunchDaemons/")
        yield Finding("R-PERS-001", f"Launch item {change}: {it['path']}", "high" if risky else "medium",
                      0.8 if risky else 0.5, "suspicious" if risky else "anomaly", {"path": it["path"]},
                      [Evidence("launchd", {**it, "change": change})], ["T1543.004" if daemon else "T1543.001"])


EXPOSED = {  # kind -> (severity, ATT&CK ids, what it is)
    "secret": ("high", ["T1552.001"], "Secret or key file"),
    "repository": ("high", ["T1213"], "Source repository folder"),
    "backup": ("medium", ["T1005"], "Backup or database dump"),
}


def _exposed(snap):
    """Files that give away data or secrets, found inside a web folder. Names only: nothing was read."""
    for it in snap.get("exposed_data") or []:
        sev, attack, label = EXPOSED.get(it["kind"], ("low", [], "File"))
        yield Finding("R-DATA-001", f"{label} in a web folder: {it['path']}", sev, 0.6, "misconfiguration",
                      {"path": it["path"]}, [Evidence("web_folder", it)], attack)


def _updates(snap):
    u = snap.get("updates")
    if u and u["security"]:
        yield Finding("R-VULN-001", f"{u['security']} security updates are not installed", "high" if u["security"] > 10
                      else "medium", 0.9, "vulnerability", {"updates": u["manager"]}, [Evidence("packages", u)],
                      ["T1190"])


def _resources(snap):
    for d in snap["resources"]["disks"]:
        if d["percent"] >= 90:
            yield Finding("R-RES-001", f"Disk almost full: {d['mount']} at {d['percent']}%", "low", 0.95, "anomaly",
                          {"mount": d["mount"]}, [Evidence("resources", d)])


def load_iocs(path) -> set[str]:
    out = set()
    if path and path.is_file():
        for line in path.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            try:
                out.add(str(ipaddress.ip_address(line)))
            except ValueError:
                pass
    return out


def run(snap: dict, baseline: dict | None, cfg, iocs: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for gen in (_auth(snap, cfg), _processes(snap), _listeners(snap, baseline), _iocs(snap, iocs or set()),
                _fim(snap, baseline), _accounts(snap, baseline), _sshd(snap), _sudo(snap), _exposed(snap), _updates(snap), _resources(snap),
                _macos_security(snap), _launch_items(snap, baseline)):
        out.extend(gen)
    return out
