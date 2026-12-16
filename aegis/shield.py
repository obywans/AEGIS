"""AEGIS SHIELD: controlled, logged and reversible defensive actions.

Each action follows the same cycle: plan (dry-run) -> pre-check -> state capture -> explicit
authorisation (--confirm, root) -> pending record -> execution -> post-check -> audit record.
Rollback re-checks the stored action (signature and validators) before it touches the system.
The AI module and the web dashboard cannot call this module.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import psutil

from .collectors.linux import parse_sshd

PROTECTED_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/etc/", "/proc/", "/sys/", "/dev/",
                      # macOS: real paths (/etc is /private/etc), the sealed system and the root home
                      "/private/etc/", "/private/var/db/", "/private/var/root/", "/System/", "/Library/Apple/")
# Freezing these can lock the administrator out or stop the whole machine.
CRITICAL_NAMES = frozenset({"init", "systemd", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd",
                            "systemd-resolved", "dbus-daemon", "dbus-broker", "kthreadd", "polkitd", "launchd", "agetty",
                            # macOS
                            "kernel_task", "WindowServer", "loginwindow", "logd", "syslogd", "opendirectoryd",
                            "securityd", "configd", "notifyd", "UserEventAgent", "coreservicesd", "mds"})
IS_MAC = platform.system() == "Darwin"
PF_ANCHOR = "com.apple/aegis"  # the default /etc/pf.conf evaluates every anchor under "com.apple/*"
PF_TABLE = "aegis_block"
PF_RULES = (f"table <{PF_TABLE}> persist\n"
            f"block drop in quick from <{PF_TABLE}> to any\n"
            f"block drop out quick from any to <{PF_TABLE}>\n")
NFT_TABLE = """table inet aegis {
  set blocklist4 { type ipv4_addr; }
  set blocklist6 { type ipv6_addr; }
  chain input { type filter hook input priority -10; policy accept;
    ip saddr @blocklist4 drop
    ip6 saddr @blocklist6 drop
  }
  chain output { type filter hook output priority -10; policy accept;
    ip daddr @blocklist4 drop
    ip6 daddr @blocklist6 drop
  }
}
"""
CHUNK = 1024 * 1024


class ShieldError(Exception):
    pass


def _run(cmd: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=30)


def _need_root() -> None:
    if os.geteuid() != 0:
        raise ShieldError("this action needs root (sudo)")


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _private(data_dir: Path) -> Path:
    """Folder for the key, lock, quarantine and backups. The data folder can be writable by the group 'aegis'
    (dashboard), so these files live one level down, in a folder that only the current user (root) owns and
    opens. A symlink, another owner or group/other access is refused: never trust what the dashboard created."""
    p = Path(os.path.realpath(data_dir)) / "private"
    os.makedirs(p.parent, mode=0o700, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        os.mkdir(p, 0o700)
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ShieldError(f"{p} must be a real folder owned by this user with mode 0700; refusing to use it")
    return p


def _check_private_fd(fd: int, what: str) -> None:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise ShieldError(f"{what} must be a regular file owned by this user with mode 0600; refusing to use it")


@contextlib.contextmanager
def _lock(data_dir: Path):
    """One shield operation at a time (watch, CLI and a second admin cannot interleave)."""
    fd = os.open(_private(data_dir) / "shield.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    _check_private_fd(fd, "shield.lock")
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ShieldError("another shield operation is running; try again when it ends") from e
        yield
    finally:
        os.close(fd)


def _key(data_dir: Path) -> bytes:
    """Root-only key that signs each stored action, so a row written into the database by another
    process (for example the unprivileged dashboard) cannot be rolled back as root."""
    p = _private(data_dir) / "shield.key"
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    _check_private_fd(fd, "shield.key")
    with os.fdopen(fd) as fh:
        return fh.read().strip().encode()


def sign(data_dir: Path, kind: str, params: dict) -> str:
    msg = json.dumps({"kind": kind, "params": params}, sort_keys=True).encode()
    return hmac.new(_key(data_dir), msg, "sha256").hexdigest()


# ---------- block IP (nftables on Linux, pf on macOS) ----------
def _token_file(data_dir: Path, ip: str) -> str:
    return str(Path(os.path.realpath(data_dir)) / "private" / "pf" / f"{ip}.token")


def plan_block_ip(ip: str, allow_private: bool = False, data_dir: Path | None = None) -> dict:
    addr = ipaddress.ip_address(ip)  # raises ValueError on bad input
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        raise ShieldError(f"refusing to block {addr}")
    if addr.is_private and not allow_private:
        raise ShieldError(f"{addr} is a private address; use --allow-private if you are sure")
    if IS_MAC:
        if data_dir is None:
            raise ShieldError("block-ip on macOS needs the data folder (pf enable token)")
        return {"kind": "block-ip", "params": {"ip": str(addr), "set": PF_TABLE, "token_file": _token_file(data_dir, str(addr))},
                "effect": f"drop all traffic from and to {addr} with pf (anchor {PF_ANCHOR}, table {PF_TABLE}). "
                          "A.E.G.I.S. takes one pf enable reference (pfctl -E) and releases only that reference on "
                          "rollback. The block is not kept after a reboot.",
                "commands": [f"pfctl -a {PF_ANCHOR} -t {PF_TABLE} -T add {addr}", "pfctl -E"],
                "rollback": {"commands": [f"pfctl -a {PF_ANCHOR} -t {PF_TABLE} -T delete {addr}", "pfctl -X <token>"]}}
    s = "blocklist4" if addr.version == 4 else "blocklist6"
    return {"kind": "block-ip", "params": {"ip": str(addr), "set": s},
            "effect": f"drop all traffic from and to {addr} with nftables (table inet aegis). "
                      "The block is not kept after a reboot.",
            "commands": [f"nft add element inet aegis {s} {{ {addr} }}"],
            "rollback": {"commands": [f"nft delete element inet aegis {s} {{ {addr} }}"]}}


def validate_block_ip(p: dict, data_dir: Path) -> None:
    addr = ipaddress.ip_address(p["ip"])
    if IS_MAC:
        ok = p["set"] == PF_TABLE and p.get("token_file") == _token_file(data_dir, str(addr))
    else:
        ok = p["set"] == ("blocklist4" if addr.version == 4 else "blocklist6")
    if str(addr) != p["ip"] or not ok:
        raise ShieldError("invalid block-ip parameters")


def _pf(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return _run(["pfctl", *args], stdin)


def _pf_check(r: subprocess.CompletedProcess, what: str) -> None:
    if r.returncode:
        raise ShieldError(f"pfctl {what} failed: {r.stderr.strip()[-300:]}")


def precheck_block_ip(p: dict) -> None:
    if IS_MAC:
        if not shutil.which("pfctl"):
            raise ShieldError("pfctl not found")
        if 'anchor "com.apple/*"' not in _pf("-s", "rules").stdout:
            raise ShieldError('the pf main ruleset has no anchor "com.apple/*": A.E.G.I.S. rules would not be '
                              "evaluated, so nothing is changed (A.E.G.I.S. never edits /etc/pf.conf)")
        if verify_block_ip(p):
            raise ShieldError(f"{p['ip']} is already blocked; nothing to do")
        return
    if not shutil.which("nft"):
        raise ShieldError("nftables (nft) is not installed")
    if verify_block_ip(p):
        raise ShieldError(f"{p['ip']} is already blocked; nothing to do")


def _exec_pf(p: dict) -> str:
    if f"<{PF_TABLE}>" not in _pf("-a", PF_ANCHOR, "-s", "rules").stdout:  # first use: load the anchor rules
        _pf_check(_pf("-a", PF_ANCHOR, "-f", "-", stdin=PF_RULES), "load anchor")
    _pf_check(_pf("-a", PF_ANCHOR, "-t", PF_TABLE, "-T", "add", p["ip"]), "table add")
    r = _pf("-E")  # pf counts enable references; prints "Token : <n>"
    m = re.search(r"Token\s*:\s*(\d+)", r.stdout + r.stderr)
    if r.returncode or not m:
        _pf("-a", PF_ANCHOR, "-t", PF_TABLE, "-T", "delete", p["ip"])  # leave no half-applied block
        raise ShieldError(f"pfctl -E failed or gave no token: {r.stderr.strip()[-300:]}")
    tf = Path(p["token_file"])
    _private(tf.parent.parent.parent)
    tf.parent.mkdir(exist_ok=True, mode=0o700)
    fd = os.open(tf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, m.group(1).encode())
    finally:
        os.close(fd)
    return f"pf enable reference {m.group(1)} taken"


def _undo_pf(p: dict) -> str:
    _pf_check(_pf("-a", PF_ANCHOR, "-t", PF_TABLE, "-T", "delete", p["ip"]), "table delete")
    tf = Path(p["token_file"])
    if not tf.exists():
        return "no pf enable token recorded"
    token = tf.read_text().strip()
    note = f"pf enable reference {token} released" if token.isdigit() and _pf("-X", token).returncode == 0 \
        else f"pf enable reference {token!r} could not be released; pf stays enabled"
    tf.unlink()
    return note


def _verify_pf(p: dict) -> bool:
    """pf is enabled, the anchor is reachable from the main ruleset, holds the drop rules, and the table has the IP."""
    test = _pf("-a", PF_ANCHOR, "-t", PF_TABLE, "-T", "test", p["ip"])
    rules = _pf("-a", PF_ANCHOR, "-s", "rules").stdout
    return ("Status: Enabled" in _pf("-s", "info").stdout
            and 'anchor "com.apple/*"' in _pf("-s", "rules").stdout
            and f"block drop in quick from <{PF_TABLE}>" in rules and f"to <{PF_TABLE}>" in rules
            and test.returncode == 0 and "1/1 addresses match" in test.stdout + test.stderr)


def exec_block_ip(p: dict) -> str | None:
    if IS_MAC:
        return _exec_pf(p)
    if _run(["nft", "list", "table", "inet", "aegis"]).returncode != 0:
        r = _run(["nft", "-f", "-"], NFT_TABLE)
        if r.returncode:
            raise ShieldError(f"nft table setup failed: {r.stderr.strip()}")
    r = _run(["nft", "add", "element", "inet", "aegis", p["set"], "{", p["ip"], "}"])
    if r.returncode:
        raise ShieldError(f"nft failed: {r.stderr.strip()}")
    return None


def undo_block_ip(p: dict) -> str | None:
    if IS_MAC:
        return _undo_pf(p)
    r = _run(["nft", "delete", "element", "inet", "aegis", p["set"], "{", p["ip"], "}"])
    if r.returncode:
        raise ShieldError(f"nft failed: {r.stderr.strip()}")
    return None


def verify_block_ip(p: dict) -> bool:
    """The element is in the set and the table still has its drop chain."""
    if IS_MAC:
        return _verify_pf(p)
    if _run(["nft", "get", "element", "inet", "aegis", p["set"], "{", p["ip"], "}"]).returncode != 0:
        return False
    chain = _run(["nft", "list", "chain", "inet", "aegis", "input"])
    return chain.returncode == 0 and f"@{p['set']} drop" in chain.stdout


# ---------- suspend process (SIGSTOP / SIGCONT) ----------
def plan_suspend(pid: int) -> dict:
    pid = int(pid)
    if pid <= 1 or pid == os.getpid():
        raise ShieldError("refusing to suspend this pid")
    try:
        proc = psutil.Process(pid)
        info = {"pid": pid, "create_time": proc.create_time(), "name": proc.name()}
        ppid = proc.ppid()
        ancestors = {p.pid for p in psutil.Process().parents()}
    except psutil.Error as e:
        raise ShieldError(f"process {pid} not found: {e}") from e
    if pid == 2 or ppid == 2 or (ppid == 0 and pid != 1):
        raise ShieldError(f"{pid} is a kernel thread; refusing")
    if pid in ancestors:
        raise ShieldError(f"{pid} is a parent of this command (your shell or session); refusing")
    if info["name"] in CRITICAL_NAMES or (info["name"] in ("sshd", "sshd-session") and ppid <= 1):
        raise ShieldError(f"{info['name']} ({pid}) is a critical system process; freezing it can lock you out")
    return {"kind": "suspend", "params": info, "effect": f"freeze process {pid} ({info['name']}) with SIGSTOP",
            "commands": [f"kill -STOP {pid}"], "rollback": {"commands": [f"kill -CONT {pid}"]}}


def validate_suspend(p: dict, data_dir: Path) -> None:
    if not isinstance(p["pid"], int) or p["pid"] <= 1 or not isinstance(p["create_time"], (int, float)):
        raise ShieldError("invalid suspend parameters")


def _same_proc(p: dict) -> psutil.Process:
    proc = psutil.Process(p["pid"])
    if abs(proc.create_time() - p["create_time"]) > 0.01:  # pid reused by another program
        raise ShieldError("the pid now belongs to another process")
    return proc


def _signal(p: dict, sig: int) -> None:
    """Send the signal to the planned process only. With a pidfd (Linux 5.3+) a reused pid cannot be hit."""
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        fd = os.pidfd_open(p["pid"])
        try:
            _same_proc(p)  # checked after the pidfd pins the process
            signal.pidfd_send_signal(fd, sig)
        finally:
            os.close(fd)
    else:
        _same_proc(p)
        os.kill(p["pid"], sig)


def precheck_suspend(p: dict) -> None:
    if _same_proc(p).status() == psutil.STATUS_STOPPED:
        raise ShieldError(f"process {p['pid']} is already stopped; nothing to do")


def exec_suspend(p: dict) -> None:
    _signal(p, signal.SIGSTOP)


def undo_suspend(p: dict) -> None:
    _signal(p, signal.SIGCONT)


def verify_suspend(p: dict) -> bool:
    try:
        return _same_proc(p).status() == psutil.STATUS_STOPPED
    except (psutil.Error, ShieldError):
        return False


# ---------- quarantine file ----------
def _check_target(real: str, data_dir: Path) -> None:
    if real.startswith(PROTECTED_PREFIXES):
        raise ShieldError(f"refusing to quarantine a system path: {real}")
    own = os.path.realpath(data_dir)
    if real == own or real.startswith(own + os.sep):
        raise ShieldError("refusing to quarantine A.E.G.I.S. own data")


def _open_parent(p: dict) -> int:
    """Open the planned directory and prove it is the same one (no symlink or directory swap)."""
    try:
        dfd = os.open(p["parent"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise ShieldError(f"directory {p['parent']} cannot be opened safely: {e}") from e
    st = os.fstat(dfd)
    if (st.st_dev, st.st_ino) != (p["parent_dev"], p["parent_ino"]):
        os.close(dfd)
        raise ShieldError(f"directory {p['parent']} was replaced since the plan; nothing done")
    return dfd


def _copy_fd(src: int, dst: int) -> str:
    h = hashlib.sha256()
    while chunk := os.read(src, CHUNK):
        h.update(chunk)
        view = memoryview(chunk)
        while view:
            view = view[os.write(dst, view):]
    os.fsync(dst)
    return h.hexdigest()


def plan_quarantine(path: str, data_dir: Path) -> dict:
    src = Path(path)
    try:
        lst = os.lstat(src)
    except OSError as e:
        raise ShieldError(f"{path}: {e}") from e
    if not stat.S_ISREG(lst.st_mode):
        raise ShieldError(f"{path} is not a regular file")
    parent = os.path.realpath(src.parent)
    real = os.path.join(parent, src.name)
    _check_target(real, data_dir)
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        pst = os.fstat(dfd)
        fd = os.open(src.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            with os.fdopen(os.dup(fd), "rb") as fh:
                digest = hashlib.file_digest(fh, "sha256").hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(dfd)
    dest = Path(os.path.realpath(data_dir)) / "private" / "quarantine" / f"{digest}.{time.time_ns()}.bin"
    params = {"path": real, "parent": parent, "name": src.name, "parent_dev": pst.st_dev, "parent_ino": pst.st_ino,
              "dev": st.st_dev, "ino": st.st_ino, "sha256": digest, "dest": str(dest),
              "mode": st.st_mode & 0o777, "uid": st.st_uid, "gid": st.st_gid}
    return {"kind": "quarantine", "params": params,
            "effect": f"copy {real} to {dest} (mode 0400, folder 0700), check its SHA-256, then delete the original",
            "commands": [f"cp {real} {dest}", f"chmod 0400 {dest}", f"rm {real}"],
            "rollback": {"commands": [f"cp {dest} {real}", f"chmod {oct(st.st_mode & 0o777)} {real}"]}}


def validate_quarantine(p: dict, data_dir: Path) -> None:
    if not os.path.isabs(p["path"]) or os.path.normpath(p["path"]) != p["path"]:
        raise ShieldError("invalid quarantine path")
    if os.path.join(p["parent"], p["name"]) != p["path"] or "/" in p["name"]:
        raise ShieldError("invalid quarantine path")
    _check_target(p["path"], data_dir)
    dest = Path(p["dest"])
    if dest.parent != Path(os.path.realpath(data_dir)) / "private" / "quarantine" or not dest.name.startswith(p["sha256"] + "."):
        raise ShieldError("quarantine copy is outside the A.E.G.I.S. quarantine folder")
    if not re.fullmatch(r"[0-9a-f]{64}", p["sha256"]) or p["mode"] & ~0o777:
        raise ShieldError("invalid quarantine parameters")


def precheck_quarantine(p: dict) -> None:
    dfd = _open_parent(p)
    try:
        try:
            st = os.stat(p["name"], dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError as e:
            raise ShieldError(f"{p['path']} no longer exists; nothing to do") from e
        if (st.st_dev, st.st_ino) != (p["dev"], p["ino"]):
            raise ShieldError(f"{p['path']} was replaced since the plan; run the plan again")
    finally:
        os.close(dfd)


def exec_quarantine(p: dict) -> None:
    dest = Path(p["dest"])
    _private(dest.parent.parent.parent)  # the 'private' folder must be safe before anything is written into it
    dest.parent.mkdir(exist_ok=True, mode=0o700)
    dfd = _open_parent(p)
    try:
        try:
            fd = os.open(p["name"], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
        except OSError as e:
            raise ShieldError(f"cannot open {p['path']} safely: {e}") from e
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (p["dev"], p["ino"]):
                raise ShieldError(f"{p['path']} was replaced since the plan; nothing done")
            out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                digest = _copy_fd(fd, out)
                os.fchmod(out, 0o400)  # owner (root) read only, never executable; folder is 0700
            finally:
                os.close(out)
        finally:
            os.close(fd)
        if digest != p["sha256"]:
            dest.unlink()
            raise ShieldError(f"{p['path']} changed since the plan (SHA-256 differs); nothing done")
        st2 = os.stat(p["name"], dir_fd=dfd, follow_symlinks=False)
        if (st2.st_dev, st2.st_ino) != (p["dev"], p["ino"]):
            dest.unlink()
            raise ShieldError(f"{p['path']} was replaced during the copy; nothing done")
        try:
            os.unlink(p["name"], dir_fd=dfd)  # copy + unlink: a running process keeps its open file
        except OSError:
            dest.unlink()  # partial completion: remove the copy, the original stays
            raise
    finally:
        os.close(dfd)


def undo_quarantine(p: dict) -> None:
    dfd = _open_parent(p)
    try:
        try:
            os.stat(p["name"], dir_fd=dfd, follow_symlinks=False)
            raise ShieldError(f"{p['path']} exists again; not overwriting it")
        except FileNotFoundError:
            pass
        src = os.open(p["dest"], os.O_RDONLY | os.O_NOFOLLOW)
        try:
            out = os.open(p["name"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            try:
                digest = _copy_fd(src, out)
                if digest == p["sha256"]:
                    if os.geteuid() == 0:
                        os.fchown(out, p["uid"], p["gid"])
                    os.fchmod(out, p["mode"] & 0o777)  # setuid/setgid bits are never restored
            finally:
                os.close(out)
        finally:
            os.close(src)
        if digest != p["sha256"]:
            os.unlink(p["name"], dir_fd=dfd)
            raise ShieldError("the quarantine copy is damaged (SHA-256 differs); nothing restored")
        os.unlink(p["dest"])
    finally:
        os.close(dfd)


def verify_quarantine(p: dict) -> bool:
    if os.path.lexists(p["path"]) or not os.path.exists(p["dest"]):
        return False
    with open(p["dest"], "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest() == p["sha256"]


# ---------- harden sshd ----------
SSHD = Path(os.environ.get("AEGIS_SSHD_CONFIG", "/etc/ssh/sshd_config"))
SSHD_BIN = shutil.which("sshd") or next((b for b in ("/usr/sbin/sshd", "/usr/bin/sshd") if os.path.exists(b)), None)
MARK = "# Set by A.E.G.I.S. shield harden-sshd\nPermitRootLogin no\n"


def _hardened(text: str) -> str:
    lines = [ln for ln in text.splitlines()
             if not re.match(r"\s*PermitRootLogin\b", ln, re.I) and ln != MARK.splitlines()[0]]
    return MARK + "\n".join(lines) + "\n"


def plan_harden_sshd(data_dir: Path) -> dict:
    if not SSHD.is_file():
        raise ShieldError(f"{SSHD} not found")
    text = SSHD.read_bytes()
    backup = Path(os.path.realpath(data_dir)) / "private" / "backups" / f"sshd_config.{time.time_ns()}"
    return {"kind": "harden-sshd",
            "params": {"file": str(SSHD), "backup": str(backup), "sha256_before": _sha256_bytes(text),
                       "sha256_after": _sha256_bytes(_hardened(text.decode()).encode())},
            "effect": "set 'PermitRootLogin no' as the first directive (sshd uses the first value). The new file is "
                      "tested with 'sshd -t' before it replaces the live file. Then sshd reloads. Open sessions stay open.",
            "commands": [f"cp {SSHD} {backup}", f"write a tested copy, then rename it over {SSHD}",
                         "(macOS: no reload, launchd starts sshd for each connection)" if IS_MAC else "systemctl reload ssh"],
            "rollback": {"commands": [f"cp {backup} {SSHD}"] if IS_MAC
                         else [f"cp {backup} {SSHD}", "systemctl reload ssh || systemctl reload sshd"]}}


def validate_harden_sshd(p: dict, data_dir: Path) -> None:
    if p["file"] != str(SSHD) or Path(p["backup"]).parent != Path(os.path.realpath(data_dir)) / "private" / "backups":
        raise ShieldError("invalid harden-sshd parameters")


def _reload_sshd() -> str:
    if IS_MAC:
        return "macOS starts sshd for each new connection: new logins use the new file, open sessions stay open"
    if not shutil.which("systemctl"):
        return "no systemctl: reload sshd yourself"
    for unit in ("ssh", "sshd"):
        if _run(["systemctl", "reload", unit]).returncode == 0:
            return f"reloaded {unit}"
    return "reload failed: reload sshd yourself"


def _replace(target: Path, data: bytes, test: bool) -> None:
    """Write next to the target, keep mode and owner, test with sshd -t, then rename (atomic)."""
    st = os.stat(target)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".sshd_config.aegis-")
    try:
        try:
            os.write(fd, data)
            os.fchmod(fd, stat.S_IMODE(st.st_mode))
            if os.geteuid() == 0:
                os.fchown(fd, st.st_uid, st.st_gid)
            os.fsync(fd)
        finally:
            os.close(fd)
        if test:
            r = _run([str(SSHD_BIN), "-t", "-f", tmp])
            if r.returncode:
                raise ShieldError(f"sshd -t rejected the new file; the live file is unchanged: {r.stderr.strip()}")
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    dfd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def precheck_harden_sshd(p: dict) -> None:
    if not SSHD_BIN:
        raise ShieldError("sshd binary not found: the new file cannot be tested, so nothing is changed")
    text = Path(p["file"]).read_bytes()
    if _sha256_bytes(text) != p["sha256_before"]:
        raise ShieldError(f"{p['file']} changed since the plan; run the plan again")
    if text.decode(errors="replace").startswith(MARK):
        raise ShieldError("PermitRootLogin no is already set by A.E.G.I.S.; nothing to do")


def exec_harden_sshd(p: dict) -> str:
    precheck_harden_sshd(p)
    src = Path(p["file"])
    text = src.read_bytes()
    backup = Path(p["backup"])
    _private(backup.parent.parent.parent)
    backup.parent.mkdir(exist_ok=True, mode=0o700)
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text)
        os.fsync(fd)
    finally:
        os.close(fd)
    _replace(src, _hardened(text.decode()).encode(), test=True)
    return _reload_sshd()


def undo_harden_sshd(p: dict) -> str:
    src = Path(p["file"])
    if _sha256_bytes(src.read_bytes()) != p["sha256_after"]:
        raise ShieldError(f"{src} changed after A.E.G.I.S. applied the fix; not overwriting your edits. "
                          f"The original is in {p['backup']}")
    old = Path(p["backup"]).read_bytes()
    if _sha256_bytes(old) != p["sha256_before"]:
        raise ShieldError(f"backup {p['backup']} is damaged (SHA-256 differs); nothing restored")
    _replace(src, old, test=False)  # the previous file was the live configuration before
    return _reload_sshd()


def verify_harden_sshd(p: dict) -> bool:
    """Prefer the effective configuration (sshd -T); fall back to parsing the file."""
    if SSHD_BIN and os.geteuid() == 0:
        r = _run([str(SSHD_BIN), "-T", "-f", p["file"]])
        for line in r.stdout.splitlines() if r.returncode == 0 else []:
            if line.lower().startswith("permitrootlogin "):
                return line.split()[1].lower() == "no"
    return parse_sshd(Path(p["file"]).read_text())["permitrootlogin"] == "no"


EXEC = {"block-ip": exec_block_ip, "suspend": exec_suspend, "quarantine": exec_quarantine, "harden-sshd": exec_harden_sshd}
UNDO = {"block-ip": undo_block_ip, "suspend": undo_suspend, "quarantine": undo_quarantine, "harden-sshd": undo_harden_sshd}
VERIFY = {"block-ip": verify_block_ip, "suspend": verify_suspend, "quarantine": verify_quarantine,
          "harden-sshd": verify_harden_sshd}
PRECHECK = {"block-ip": precheck_block_ip, "suspend": precheck_suspend, "quarantine": precheck_quarantine,
            "harden-sshd": precheck_harden_sshd}
VALIDATE = {"block-ip": validate_block_ip, "suspend": validate_suspend, "quarantine": validate_quarantine,
            "harden-sshd": validate_harden_sshd}
ERRORS = (ShieldError, OSError, psutil.Error, subprocess.SubprocessError, KeyError, TypeError, ValueError)


def execute(store, plan: dict, finding_id: str | None, confirm: bool, actor: str) -> dict:
    """Dry-run unless confirm. Returns a result dict; every step is audited."""
    store.audit(actor, "shield.plan", {"finding": finding_id, **plan})
    if not confirm:
        return {"dry_run": True, **plan}
    _need_root()
    kind, p = plan["kind"], plan["params"]
    data_dir = store.path.parent
    with _lock(data_dir):
        try:
            PRECHECK[kind](p)
        except ERRORS as e:
            store.audit(actor, "shield.refused", {"finding": finding_id, "kind": kind, "error": str(e)})
            raise ShieldError(str(e)) from e
        rb = {**plan["rollback"], "mac": sign(data_dir, kind, p)}
        aid = store.add_action(finding_id, kind, p, "pending", rb)  # recorded before any change
        store.audit(actor, "shield.start", {"action": aid, "finding": finding_id, "kind": kind})
        try:
            note = EXEC[kind](p)
        except ERRORS as e:
            store.update_action(aid, status="failed")
            store.audit(actor, "shield.failed", {"action": aid, "finding": finding_id, "kind": kind, "error": str(e)})
            raise ShieldError(str(e)) from e
        store.update_action(aid, status="applied")
        ok = VERIFY[kind](p)
        store.update_action(aid, verified="pass" if ok else "fail")
        if ok and finding_id:
            store.set_status(finding_id, "mitigated")
        store.audit(actor, "shield.applied", {"action": aid, "finding": finding_id, "kind": kind,
                                              "verified": ok, "note": note or ""})
    return {"dry_run": False, "action_id": aid, "verified": ok, "note": note or "", **plan}


def rollback(store, action_id: int, actor: str) -> dict:
    _need_root()
    data_dir = store.path.parent
    with _lock(data_dir):
        a = store.action(action_id)
        if not a:
            raise ShieldError(f"action {action_id} not found")
        if a["status"] not in ("applied", "pending"):
            raise ShieldError(f"action {action_id} is {a['status']}; only applied or interrupted actions roll back")
        try:
            if a["kind"] not in UNDO:
                raise ShieldError(f"unknown action kind {a['kind']!r}")
            mac = a["rollback"].get("mac", "")
            if not hmac.compare_digest(str(mac), sign(data_dir, a["kind"], a["params"])):
                raise ShieldError("signature missing or wrong: the record was not written by A.E.G.I.S. shield "
                                  f"(or comes from v0.1). Undo by hand: {a['rollback'].get('commands')}")
            VALIDATE[a["kind"]](a["params"], data_dir)
        except (ShieldError, KeyError, TypeError, ValueError) as e:
            store.audit(actor, "shield.rollback_refused", {"action": action_id, "error": str(e)})
            raise ShieldError(f"rollback refused: {e}") from e
        try:
            note = UNDO[a["kind"]](a["params"])
        except ERRORS as e:
            store.audit(actor, "shield.rollback_failed", {"action": action_id, "kind": a["kind"], "error": str(e)})
            raise ShieldError(f"rollback failed, state unchanged by A.E.G.I.S.: {e}") from e
        store.update_action(action_id, status="rolled-back")
        if a["finding_id"]:
            store.set_status(a["finding_id"], "open")
        store.audit(actor, "shield.rollback", {"action": action_id, "kind": a["kind"], "note": note or ""})
    return {"action_id": action_id, "status": "rolled-back", "note": note or ""}


def verify_action(a: dict) -> bool:
    return a["status"] == "applied" and VERIFY[a["kind"]](a["params"])
