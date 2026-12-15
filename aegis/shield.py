"""AEGIS SHIELD: controlled, logged and reversible defensive actions.

Rules: dry-run by default; --confirm executes; root only; each action stores the data to undo it;
every plan, execution, verification and rollback goes to the audit log. The AI module cannot call this.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path

import psutil

from .collectors.linux import parse_sshd

PROTECTED_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/etc/", "/proc/", "/sys/", "/dev/")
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


class ShieldError(Exception):
    pass


def _run(cmd: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=30)


def _need_root() -> None:
    if os.geteuid() != 0:
        raise ShieldError("this action needs root (sudo)")


# ---------- block IP (nftables) ----------
def plan_block_ip(ip: str, allow_private: bool = False) -> dict:
    addr = ipaddress.ip_address(ip)  # raises ValueError on bad input
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        raise ShieldError(f"refusing to block {addr}")
    if addr.is_private and not allow_private:
        raise ShieldError(f"{addr} is a private address; use --allow-private if you are sure")
    s = "blocklist4" if addr.version == 4 else "blocklist6"
    return {"kind": "block-ip", "params": {"ip": str(addr), "set": s},
            "effect": f"drop all traffic from and to {addr} with nftables (table inet aegis)",
            "commands": [f"nft add element inet aegis {s} {{ {addr} }}"],
            "rollback": {"commands": [f"nft delete element inet aegis {s} {{ {addr} }}"]}}


def exec_block_ip(p: dict) -> None:
    if not shutil.which("nft"):
        raise ShieldError("nftables (nft) is not installed")
    if _run(["nft", "list", "table", "inet", "aegis"]).returncode != 0:
        r = _run(["nft", "-f", "-"], NFT_TABLE)
        if r.returncode:
            raise ShieldError(f"nft table setup failed: {r.stderr.strip()}")
    r = _run(["nft", "add", "element", "inet", "aegis", p["set"], "{", p["ip"], "}"])
    if r.returncode:
        raise ShieldError(f"nft failed: {r.stderr.strip()}")


def undo_block_ip(p: dict) -> None:
    r = _run(["nft", "delete", "element", "inet", "aegis", p["set"], "{", p["ip"], "}"])
    if r.returncode:
        raise ShieldError(f"nft failed: {r.stderr.strip()}")


def verify_block_ip(p: dict) -> bool:
    return _run(["nft", "get", "element", "inet", "aegis", p["set"], "{", p["ip"], "}"]).returncode == 0


# ---------- suspend process (SIGSTOP / SIGCONT) ----------
def plan_suspend(pid: int) -> dict:
    pid = int(pid)
    if pid <= 1 or pid == os.getpid():
        raise ShieldError("refusing to suspend this pid")
    try:
        proc = psutil.Process(pid)
        info = {"pid": pid, "create_time": proc.create_time(), "name": proc.name()}
    except psutil.Error as e:
        raise ShieldError(f"process {pid} not found: {e}") from e
    return {"kind": "suspend", "params": info, "effect": f"freeze process {pid} ({info['name']}) with SIGSTOP",
            "commands": [f"kill -STOP {pid}"], "rollback": {"commands": [f"kill -CONT {pid}"]}}


def _same_proc(p: dict) -> psutil.Process:
    proc = psutil.Process(p["pid"])
    if abs(proc.create_time() - p["create_time"]) > 0.01:  # pid reused by another program
        raise ShieldError("the pid now belongs to another process")
    return proc


def exec_suspend(p: dict) -> None:
    _same_proc(p)
    os.kill(p["pid"], signal.SIGSTOP)


def undo_suspend(p: dict) -> None:
    _same_proc(p)
    os.kill(p["pid"], signal.SIGCONT)


def verify_suspend(p: dict) -> bool:
    try:
        return _same_proc(p).status() == psutil.STATUS_STOPPED
    except (psutil.Error, ShieldError):
        return False


# ---------- quarantine file ----------
def plan_quarantine(path: str, data_dir: Path) -> dict:
    src = Path(path)
    if src.is_symlink() or not src.is_file():
        raise ShieldError(f"{path} is not a regular file")
    real = str(src.resolve())
    if real.startswith(PROTECTED_PREFIXES):
        raise ShieldError(f"refusing to quarantine a system path: {real}")
    with open(real, "rb") as fh:
        digest = hashlib.file_digest(fh, "sha256").hexdigest()
    st = os.stat(real)
    dest = data_dir / "quarantine" / f"{digest}.bin"
    return {"kind": "quarantine", "params": {"path": real, "sha256": digest, "dest": str(dest),
                                             "mode": st.st_mode & 0o7777, "uid": st.st_uid, "gid": st.st_gid},
            "effect": f"move {real} to {dest} with mode 000", "commands": [f"mv {real} {dest}", f"chmod 000 {dest}"],
            "rollback": {"commands": [f"mv {dest} {real}"]}}


def exec_quarantine(p: dict) -> None:
    dest = Path(p["dest"])
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # copy + unlink (not rename): a running process keeps pointing at the old path, so findings keep their identity
    shutil.copyfile(p["path"], dest)
    os.chmod(dest, 0)
    os.unlink(p["path"])


def undo_quarantine(p: dict) -> None:
    if os.path.exists(p["path"]):
        raise ShieldError(f"{p['path']} exists again; not overwriting it")
    shutil.move(p["dest"], p["path"])
    os.chmod(p["path"], p["mode"])
    os.chown(p["path"], p["uid"], p["gid"])


def verify_quarantine(p: dict) -> bool:
    if os.path.exists(p["path"]) or not os.path.exists(p["dest"]):
        return False
    with open(p["dest"], "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest() == p["sha256"]


# ---------- harden sshd ----------
SSHD = Path(os.environ.get("AEGIS_SSHD_CONFIG", "/etc/ssh/sshd_config"))


def plan_harden_sshd(data_dir: Path) -> dict:
    if not SSHD.is_file():
        raise ShieldError(f"{SSHD} not found")
    backup = data_dir / "backups" / f"sshd_config.{int(time.time())}"
    return {"kind": "harden-sshd", "params": {"file": str(SSHD), "backup": str(backup)},
            "effect": "set 'PermitRootLogin no' as the first directive (sshd uses the first value), test with sshd -t, "
                      "then reload sshd. Existing sessions stay open.",
            "commands": [f"cp {SSHD} {backup}", f"edit {SSHD}", "sshd -t", "systemctl reload ssh || systemctl reload sshd"],
            "rollback": {"commands": [f"cp {backup} {SSHD}", "systemctl reload ssh || systemctl reload sshd"]}}


def _reload_sshd() -> str:
    if not shutil.which("systemctl"):
        return "no systemctl: reload sshd yourself"
    for unit in ("ssh", "sshd"):
        if _run(["systemctl", "reload", unit]).returncode == 0:
            return f"reloaded {unit}"
    return "reload failed: reload sshd yourself"


def exec_harden_sshd(p: dict) -> str:
    src = Path(p["file"])
    backup = Path(p["backup"])
    backup.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copy2(src, backup)
    lines = [ln for ln in src.read_text().splitlines() if not re.match(r"\s*PermitRootLogin\b", ln, re.I)]
    src.write_text("# Set by A.E.G.I.S. shield harden-sshd\nPermitRootLogin no\n" + "\n".join(lines) + "\n")
    if shutil.which("sshd"):
        r = _run(["sshd", "-t", "-f", str(src)])
        if r.returncode:
            shutil.copy2(backup, src)
            raise ShieldError(f"sshd -t rejected the new file, original restored: {r.stderr.strip()}")
    return _reload_sshd()


def undo_harden_sshd(p: dict) -> str:
    shutil.copy2(p["backup"], p["file"])
    return _reload_sshd()


def verify_harden_sshd(p: dict) -> bool:
    return parse_sshd(Path(p["file"]).read_text())["permitrootlogin"] == "no"


EXEC = {"block-ip": exec_block_ip, "suspend": exec_suspend, "quarantine": exec_quarantine, "harden-sshd": exec_harden_sshd}
UNDO = {"block-ip": undo_block_ip, "suspend": undo_suspend, "quarantine": undo_quarantine, "harden-sshd": undo_harden_sshd}
VERIFY = {"block-ip": verify_block_ip, "suspend": verify_suspend, "quarantine": verify_quarantine,
          "harden-sshd": verify_harden_sshd}


def execute(store, plan: dict, finding_id: str | None, confirm: bool, actor: str) -> dict:
    """Dry-run unless confirm. Returns a result dict; every step is audited."""
    store.audit(actor, "shield.plan", {"finding": finding_id, **plan})
    if not confirm:
        return {"dry_run": True, **plan}
    _need_root()
    try:
        note = EXEC[plan["kind"]](plan["params"])
    except (ShieldError, OSError) as e:
        store.audit(actor, "shield.failed", {"finding": finding_id, "kind": plan["kind"], "error": str(e)})
        raise ShieldError(str(e)) from e
    aid = store.add_action(finding_id, plan["kind"], plan["params"], "applied", plan["rollback"])
    ok = VERIFY[plan["kind"]](plan["params"])
    store.update_action(aid, verified="pass" if ok else "fail")
    if ok and finding_id:
        store.set_status(finding_id, "mitigated")
    store.audit(actor, "shield.applied", {"action": aid, "finding": finding_id, "kind": plan["kind"],
                                          "verified": ok, "note": note or ""})
    return {"dry_run": False, "action_id": aid, "verified": ok, "note": note or "", **plan}


def rollback(store, action_id: int, actor: str) -> dict:
    _need_root()
    a = store.action(action_id)
    if not a:
        raise ShieldError(f"action {action_id} not found")
    if a["status"] != "applied":
        raise ShieldError(f"action {action_id} is {a['status']}, not applied")
    note = UNDO[a["kind"]](a["params"])
    store.update_action(action_id, status="rolled-back")
    if a["finding_id"]:
        store.set_status(a["finding_id"], "open")
    store.audit(actor, "shield.rollback", {"action": action_id, "kind": a["kind"], "note": note or ""})
    return {"action_id": action_id, "status": "rolled-back", "note": note or ""}


def verify_action(a: dict) -> bool:
    return a["status"] == "applied" and VERIFY[a["kind"]](a["params"])
