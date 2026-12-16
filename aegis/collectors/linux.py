"""Linux collector. Reads processes, sockets, auth logs, file hashes, accounts, sshd and updates.

All text read here comes from the observed system and is UNTRUSTED: values are validated or trimmed.
"""

from __future__ import annotations

import glob
import hashlib
import ipaddress
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path

import psutil

from .exposed import exposed_data

MAX_LOG_BYTES = 5 * 1024 * 1024
SUSPICIOUS_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")

AUTH_PATTERNS = [
    ("failed", re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S{1,64}) from (?P<ip>[0-9a-fA-F:.]+)")),
    ("invalid", re.compile(r"Invalid user (?P<user>\S{0,64}) from (?P<ip>[0-9a-fA-F:.]+)")),
    ("accepted", re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S{1,64}) from (?P<ip>[0-9a-fA-F:.]+)")),
]


def clean(s: str, n: int = 300) -> str:
    """Trim and strip control characters from untrusted text."""
    return _CTRL.sub(" ", str(s))[:n]


def valid_ip(s: str) -> str | None:
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def parse_auth_lines(lines) -> list[dict]:
    events = []
    for line in lines:
        for kind, rx in AUTH_PATTERNS:
            m = rx.search(line)
            if m:
                ip = valid_ip(m.group("ip"))
                if ip:
                    events.append({"kind": kind, "user": clean(m.group("user"), 64), "ip": ip,
                                   "line": clean(line.strip())})
                break
    return events


def _tail(path: str) -> list[str]:
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - MAX_LOG_BYTES))
        return fh.read().decode("utf-8", "replace").splitlines()


def auth_events(cfg) -> tuple[list[dict], str]:
    for path in cfg.auth_logs:
        if os.access(path, os.R_OK):
            return parse_auth_lines(_tail(path)), path
    if shutil.which("journalctl"):
        r = subprocess.run(["journalctl", "-u", "ssh", "-u", "sshd", "--since", "-24h", "--no-pager", "-o", "short-iso"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            return parse_auth_lines(r.stdout.splitlines()[-50000:]), "journald"
    return [], "unavailable"


def processes() -> list[dict]:
    out = []
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]):
        i = p.info
        exe = i.get("exe") or ""
        if not exe:  # psutil hides the " (deleted)" suffix; read the link directly
            try:
                exe = os.readlink(f"/proc/{i['pid']}/exe")
            except OSError:
                exe = ""
        out.append({"pid": i["pid"], "ppid": i["ppid"], "name": clean(i["name"] or "", 64), "exe": clean(exe),
                    "cmdline": clean(" ".join(i.get("cmdline") or [])), "user": i.get("username") or "?",
                    "started": i.get("create_time")})
    return out


def sockets() -> tuple[list[dict], list[dict]]:
    names = {}
    listeners, conns = [], []
    try:
        all_conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return [], []
    for c in all_conns:
        pname = ""
        if c.pid:
            if c.pid not in names:
                try:
                    names[c.pid] = psutil.Process(c.pid).name()
                except psutil.Error:
                    names[c.pid] = ""
            pname = names[c.pid]
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        if c.status == psutil.CONN_LISTEN or (proto == "udp" and not c.raddr):
            listeners.append({"proto": proto, "addr": c.laddr.ip, "port": c.laddr.port, "pid": c.pid, "process": pname})
        elif c.raddr and c.status == psutil.CONN_ESTABLISHED:
            conns.append({"laddr": c.laddr.ip, "lport": c.laddr.port, "raddr": c.raddr.ip, "rport": c.raddr.port,
                          "pid": c.pid, "process": pname})
    return listeners, conns


def file_state(path: str) -> dict | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    h = None
    if stat.S_ISREG(st.st_mode):
        try:
            with open(path, "rb") as fh:
                h = hashlib.file_digest(fh, "sha256").hexdigest()
        except OSError:
            h = "unreadable"
    out = {"sha256": h, "mode": oct(st.st_mode & 0o7777), "uid": st.st_uid, "size": st.st_size}
    if stat.S_ISLNK(st.st_mode):  # only for links, so states recorded by 0.1 stay comparable
        try:
            out["link"] = clean(os.readlink(path), 300)
        except OSError:
            out["link"] = "unreadable"
    return out


def accounts() -> tuple[list[dict], list[str]]:
    users, empty = [], []
    try:
        for line in Path("/etc/passwd").read_text().splitlines():
            parts = line.split(":")
            if len(parts) >= 7 and parts[2].isdigit():
                users.append({"name": clean(parts[0], 64), "uid": int(parts[2]), "shell": clean(parts[6], 100)})
    except OSError:
        pass
    try:
        for line in Path("/etc/shadow").read_text().splitlines():
            parts = line.split(":")
            if len(parts) > 1 and parts[1] == "":
                empty.append(clean(parts[0], 64))
    except OSError:
        pass
    return users, empty


def parse_sshd(text: str, base: Path = Path("/etc/ssh")) -> dict:
    """First value wins, like sshd. Follows Include lines."""
    found: dict[str, str] = {}

    def walk(t: str) -> None:
        for raw in t.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = re.split(r"[\s=]+", line, maxsplit=1)
            key, val = parts[0].lower(), (parts[1] if len(parts) > 1 else "").strip().lower()
            if key == "match":  # settings after Match apply conditionally; stop at the global section end
                return
            if key == "include":
                for pat in val.split():
                    pat = pat if pat.startswith("/") else str(base / pat)
                    for inc in sorted(glob.glob(pat)):
                        try:
                            walk(Path(inc).read_text())
                        except OSError:
                            pass
            else:
                found.setdefault(key, val)

    walk(text)
    return {"permitrootlogin": found.get("permitrootlogin", "prohibit-password"),
            "passwordauthentication": found.get("passwordauthentication", "yes"),
            "permitemptypasswords": found.get("permitemptypasswords", "no")}


def sshd_config() -> dict | None:
    p = Path("/etc/ssh/sshd_config")
    if not p.is_file():
        return None
    try:
        return parse_sshd(p.read_text())
    except OSError:
        return None


def pending_updates() -> dict | None:
    if shutil.which("apt-get"):
        r = subprocess.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], capture_output=True, text=True,
                           timeout=120, env={**os.environ, "LANG": "C"})
        inst = [ln for ln in r.stdout.splitlines() if ln.startswith("Inst ")]
        sec = [ln.split()[1] for ln in inst if "security" in ln.lower()]
        return {"manager": "apt", "total": len(inst), "security": len(sec), "security_packages": sec[:50],
                "note": "based on the local package index; run 'apt-get update' to refresh it"}
    if shutil.which("dnf"):
        r = subprocess.run(["dnf", "-q", "updateinfo", "list", "--security"], capture_output=True, text=True, timeout=300)
        pk = sorted({ln.split()[-1] for ln in r.stdout.splitlines() if ln.strip()})
        return {"manager": "dnf", "total": None, "security": len(pk), "security_packages": pk[:50], "note": ""}
    return None


def host_info() -> dict:
    distro = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            k, _, v = line.partition("=")
            distro[k] = v.strip('"')
    except OSError:
        pass
    return {"hostname": clean(socket.gethostname(), 100), "os": "linux", "kernel": platform.release(),
            "distro": distro.get("PRETTY_NAME", "unknown"), "family": distro.get("ID_LIKE", distro.get("ID", "")),
            "is_root": os.geteuid() == 0}


# Read-only image file systems (snap packages, ISO images) are always 100 % full by design
READ_ONLY_FS = frozenset({"squashfs", "iso9660", "udf", "erofs", "cramfs"})


def resources() -> dict:
    disks = []
    for part in psutil.disk_partitions(all=False):
        if part.fstype in READ_ONLY_FS:
            continue
        try:
            disks.append({"mount": part.mountpoint, "percent": psutil.disk_usage(part.mountpoint).percent})
        except OSError:
            pass
    return {"cpu_percent": psutil.cpu_percent(interval=0.5), "mem_percent": psutil.virtual_memory().percent,
            "load": os.getloadavg(), "disks": disks}


_SUDO_TAGS = re.compile(r"^((?:[A-Z_]+:\s*)+)(.*)$")
_SUDO_SKIP = ("Defaults", "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")


def parse_sudoers(text: str) -> list[dict]:
    """Sudo rules that give root without a password: the tag NOPASSWD with the command ALL. root is ignored."""
    found = []
    for raw in re.sub(r"\\\n", " ", text).splitlines():
        line = re.split(r"\s#", raw.strip(), maxsplit=1)[0].strip()
        if not line or line[0] in "#@" or line.startswith(_SUDO_SKIP) or "=" not in line:
            continue
        left, right = line.split("=", 1)
        parts = left.strip().rsplit(None, 1)
        if len(parts) != 2:
            continue
        who, nopass = parts[0].strip(), False
        for seg in right.split(","):
            seg = re.sub(r"^\s*\([^)]*\)\s*", "", seg)
            m = _SUDO_TAGS.match(seg.strip())
            tags, cmd = (m.group(1), m.group(2)) if m else ("", seg.strip())
            for tag in re.findall(r"([A-Z_]+):", tags):
                if tag == "NOPASSWD":
                    nopass = True
                elif tag == "PASSWD":
                    nopass = False
            if nopass and cmd.strip() == "ALL" and who != "root":
                found.append({"who": clean(who, 64), "rule": clean(line, 200)})
                break
    return found


def sudo_rules() -> list[dict] | None:
    """Rules from /etc/sudoers and /etc/sudoers.d. None when no file can be read (not root): then there is no finding."""
    rules: list[dict] = []
    readable = False
    for p in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))[:100]:
        base = os.path.basename(p)
        if p != "/etc/sudoers" and ("." in base or base.endswith("~")):
            continue  # sudo ignores these names
        try:
            with open(p, "rb") as fh:
                text = fh.read(256 * 1024).decode("utf-8", "replace")
        except OSError:
            continue
        readable = True
        rules.extend({**r, "file": p} for r in parse_sudoers(text))
    return rules if readable else None


def collect(cfg) -> dict:
    t0 = time.time()
    events, auth_source = auth_events(cfg)
    listeners, conns = sockets()
    users, empty = accounts()
    snap = {
        "collected_at": t0,
        "host": host_info(),
        "resources": resources(),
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
        "sudo_rules": sudo_rules(),
        "exposed_data": exposed_data(cfg.web_roots),
    }
    snap["collect_seconds"] = round(time.time() - t0, 2)
    return snap
