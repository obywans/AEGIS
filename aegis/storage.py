"""SQLite storage: findings, scans, actions, baseline and a hash-chained audit log."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, rule_id TEXT, severity TEXT, status TEXT,
  first_seen REAL, last_seen REAL, body TEXT);
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, ts REAL, summary TEXT);
CREATE TABLE IF NOT EXISTS actions (
  id INTEGER PRIMARY KEY, ts REAL, finding_id TEXT, kind TEXT, params TEXT,
  status TEXT, rollback TEXT, verified TEXT);
CREATE TABLE IF NOT EXISTS baseline (key TEXT PRIMARY KEY, body TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, ts REAL, actor TEXT, event TEXT, detail TEXT, prev TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS analyses (finding_id TEXT PRIMARY KEY, ts REAL, body TEXT);
CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY, ts REAL, actor TEXT, op TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS baseline_history (id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, sha256 TEXT, body TEXT);
"""

GENESIS = "0" * 64
EXPORT_FORMAT = "aegis-audit-export/1"


class BaselineError(Exception):
    """The stored baseline cannot be trusted (damaged, or changed outside A.E.G.I.S.)."""


def row_hash(prev: str, r: dict) -> str:
    return hashlib.sha256(f"{prev}|{r['ts']!r}|{r['actor']}|{r['event']}|{r['detail']}".encode()).hexdigest()


def check_chain(rows: list[dict]) -> dict:
    prev, expected_seq = GENESIS, None
    for n, r in enumerate(rows, 1):
        try:
            if expected_seq is not None and r["seq"] != expected_seq:
                return {"ok": False, "entries": n, "first_bad": r["seq"], "reason": f"gap: row {expected_seq} is missing"}
            if r["prev"] != prev:
                return {"ok": False, "entries": n, "first_bad": r["seq"], "reason": "link to the previous row is wrong"}
            if r["hash"] != row_hash(prev, r):
                return {"ok": False, "entries": n, "first_bad": r["seq"], "reason": "row content does not match its hash"}
        except (KeyError, TypeError):
            return {"ok": False, "entries": n, "first_bad": None, "reason": "malformed row"}
        prev, expected_seq = r["hash"], r["seq"] + 1
    return {"ok": True, "entries": len(rows), "first_bad": None, "reason": ""}


class Store:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        # Create the file private before SQLite opens it (no umask window). In a shared install the data
        # folder has the setgid bit (group 'aegis', see docs/INSTALL.md): then the group may read and write.
        shared = self.path.parent.is_dir() and bool(self.path.parent.stat().st_mode & stat.S_ISGID)
        with contextlib.suppress(FileExistsError):
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o660 if shared else 0o600)  # exact mode: the umask (022 for root) must not remove group write
            os.close(fd)
        self.db = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.RLock()  # the web server shares one connection between threads
        with self._lock:
            self.db.executescript(SCHEMA)

    @contextlib.contextmanager
    def _tx(self, immediate: bool = False):
        """One write transaction. IMMEDIATE takes the database write lock before the first read."""
        with self._lock:
            if immediate:
                self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.rollback()
                raise
            self.db.commit()

    # ---- audit (tamper-evident: each row hashes the previous row) ----
    def audit(self, actor: str, event: str, detail: dict) -> None:
        body = json.dumps(detail, sort_keys=True, default=str)
        # read of the last hash and insert in one locked transaction: concurrent writers cannot fork the chain
        with self._tx(immediate=True) as db:
            row = db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            ts = time.time()
            h = hashlib.sha256(f"{prev}|{ts!r}|{actor}|{event}|{body}".encode()).hexdigest()
            db.execute("INSERT INTO audit (ts, actor, event, detail, prev, hash) VALUES (?,?,?,?,?,?)",
                       (ts, actor, event, body, prev, h))

    def audit_verify(self) -> tuple[bool, int, int | None]:
        """Returns (ok, rows checked, first bad seq). See audit_check() for the reason."""
        r = self.audit_check()
        return r["ok"], r["entries"], r["first_bad"]

    def audit_check(self) -> dict:
        """Recompute the chain. Detects edited, deleted (inside the chain), reordered and substituted rows,
        wrong links and gaps in the sequence. It cannot detect removal of the last rows or a complete
        rebuild of the chain: compare with an exported anchor for that (verify_against())."""
        with self._lock:
            rows = [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY seq")]
        return check_chain(rows)

    def audit_export(self) -> dict:
        """All audit rows plus the head (last seq and hash). Keep a copy on another machine as an anchor."""
        with self._lock:
            rows = [dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY seq")]
        head = {"seq": rows[-1]["seq"], "hash": rows[-1]["hash"]} if rows else {"seq": 0, "hash": GENESIS}
        return {"format": EXPORT_FORMAT, "exported_at": time.time(), "count": len(rows), "head": head, "rows": rows}

    def verify_against(self, anchor: dict) -> dict:
        """Compare the local log with an earlier export. Every exported row must still exist unchanged."""
        own = check_chain(anchor.get("rows", []))
        if anchor.get("format") != EXPORT_FORMAT or not own["ok"] or own["entries"] != anchor.get("count") or (
                anchor["rows"] and anchor["head"] != {"seq": anchor["rows"][-1]["seq"], "hash": anchor["rows"][-1]["hash"]}):
            return {"ok": False, "reason": "the anchor file itself is damaged or not an A.E.G.I.S. export"}
        local = self.audit_check()
        if not local["ok"]:
            return {"ok": False, "reason": f"local chain broken: {local['reason']}", "first_bad": local["first_bad"]}
        with self._lock:
            have = {r["seq"]: r["hash"] for r in self.db.execute("SELECT seq, hash FROM audit")}
        for r in anchor["rows"]:
            if have.get(r["seq"]) != r["hash"]:
                return {"ok": False, "first_bad": r["seq"],
                        "reason": f"row {r['seq']} of the anchor is missing or different (truncation or rewrite)"}
        return {"ok": True, "reason": "", "anchor_head": anchor["head"], "local_entries": local["entries"],
                "after_anchor": local["entries"] - anchor["count"]}

    def audit_rows(self, limit: int = 200) -> list[dict]:
        rows = self.db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]

    # ---- findings ----
    def upsert_findings(self, findings: list[Finding], scan_ts: float, resolve: bool = True) -> dict:
        """Store current findings. Open findings not seen in this scan become 'resolved', but only when the
        scan saw everything (resolve=True). A partial scan (not root) cannot prove that something went away."""
        with self._lock:
            return self._upsert(findings, scan_ts, resolve)

    def _upsert(self, findings: list[Finding], scan_ts: float, resolve: bool) -> dict:
        seen, new = set(), []
        for f in findings:
            seen.add(f.id)
            cur = self.db.execute("SELECT status FROM findings WHERE id=?", (f.id,)).fetchone()
            body = json.dumps(f.to_dict())
            if cur is None:
                new.append(f.id)
                self.db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?)",
                                (f.id, f.rule_id, f.severity, "open", scan_ts, scan_ts, body))
            else:
                status = "open" if cur["status"] == "resolved" else cur["status"]
                self.db.execute("UPDATE findings SET last_seen=?, body=?, status=? WHERE id=?",
                                (scan_ts, body, status, f.id))
        resolved = []
        for r in self.db.execute("SELECT id FROM findings WHERE status IN ('open','mitigated')").fetchall():
            if resolve and r["id"] not in seen:
                resolved.append(r["id"])
                self.db.execute("UPDATE findings SET status='resolved' WHERE id=?", (r["id"],))
        self.db.commit()
        return {"new": new, "resolved": resolved}

    def set_status(self, finding_id: str, status: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))

    def findings(self, status: str | None = None) -> list[dict]:
        q = "SELECT * FROM findings"
        args: tuple[str, ...] = ()
        if status:
            q, args = q + " WHERE status=?", (status,)
        out = []
        for r in self.db.execute(q + " ORDER BY last_seen DESC", args):
            out.append({"status": r["status"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                        **json.loads(r["body"])})
        order = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}
        return sorted(out, key=lambda f: (f["status"] != "open", order[f["severity"]]))

    def finding(self, finding_id: str) -> dict | None:
        r = self.db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not r:
            return None
        return {"status": r["status"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                **json.loads(r["body"])}

    # ---- scans ----
    def add_scan(self, ts: float, summary: dict) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO scans (ts, summary) VALUES (?,?)", (ts, json.dumps(summary)))

    def scans(self, limit: int = 30) -> list[dict]:
        rows = self.db.execute("SELECT * FROM scans ORDER BY ts DESC LIMIT ?", (limit,))
        return [{"ts": r["ts"], **json.loads(r["summary"])} for r in rows]

    # ---- baseline ----
    def get_baseline(self, key: str):
        r = self.db.execute("SELECT body FROM baseline WHERE key=?", (key,)).fetchone()
        return json.loads(r["body"]) if r else None

    def set_baseline(self, key: str, body) -> None:
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO baseline VALUES (?,?,?)", (key, json.dumps(body), time.time()))

    def set_system_baseline(self, body: dict, actor: str, action: str) -> None:
        """Store the reference state and keep every version in baseline_history."""
        raw = json.dumps(body, sort_keys=True)
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO baseline VALUES (?,?,?)", ("system", raw, time.time()))
            db.execute("INSERT INTO baseline_history (ts, actor, action, sha256, body) VALUES (?,?,?,?,?)",
                       (time.time(), actor, action, hashlib.sha256(raw.encode()).hexdigest(), raw))

    def system_baseline(self) -> dict | None:
        r = self.db.execute("SELECT body FROM baseline WHERE key='system'").fetchone()
        if not r:
            return None
        try:
            body = json.loads(r["body"])
            if not isinstance(body, dict) or not isinstance(body.get("files"), dict):
                raise ValueError("unexpected structure")
        except ValueError as e:
            raise BaselineError(f"the baseline is damaged ({e}); review the system, then run 'aegis baseline --accept'") from e
        last = self.db.execute("SELECT sha256 FROM baseline_history ORDER BY id DESC LIMIT 1").fetchone()
        if last and last["sha256"] != hashlib.sha256(r["body"].encode()).hexdigest():
            raise BaselineError("the baseline was changed outside A.E.G.I.S. (hash differs from its history)")
        return body

    def baseline_history(self, limit: int = 50) -> list[dict]:
        rows = self.db.execute("SELECT id, ts, actor, action, sha256 FROM baseline_history ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    # ---- actions ----
    def add_action(self, finding_id: str | None, kind: str, params: dict, status: str, rollback: dict) -> int:
        with self._tx() as db:
            cur = db.execute(
                "INSERT INTO actions (ts, finding_id, kind, params, status, rollback, verified) VALUES (?,?,?,?,?,?,?)",
                (time.time(), finding_id, kind, json.dumps(params), status, json.dumps(rollback), ""))
        return int(cur.lastrowid or 0)

    def update_action(self, action_id: int, **cols) -> None:
        with self._tx() as db:
            for k, v in cols.items():
                if k not in ("status", "verified"):
                    raise ValueError(k)
                db.execute(f"UPDATE actions SET {k}=? WHERE id=?", (v, action_id))  # noqa: S608 - k is whitelisted

    def actions(self, finding_id: str | None = None) -> list[dict]:
        q = "SELECT * FROM actions"
        args: tuple[str, ...] = ()
        if finding_id:
            q, args = q + " WHERE finding_id=?", (finding_id,)
        rows = self.db.execute(q + " ORDER BY id DESC", args)
        return [dict(r) | {"params": json.loads(r["params"]), "rollback": json.loads(r["rollback"])} for r in rows]

    def action(self, action_id: int) -> dict | None:
        r = self.db.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
        return dict(r) | {"params": json.loads(r["params"]), "rollback": json.loads(r["rollback"])} if r else None

    # ---- analyses ----
    def save_analysis(self, finding_id: str, body: dict) -> None:
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO analyses VALUES (?,?,?)", (finding_id, time.time(), json.dumps(body)))

    def analysis(self, finding_id: str) -> dict | None:
        r = self.db.execute("SELECT body FROM analyses WHERE finding_id=?", (finding_id,)).fetchone()
        return json.loads(r["body"]) if r else None

    # ---- requests from the unprivileged dashboard to the privileged monitor (allowlist: scan) ----
    def request_scan(self, actor: str) -> int:
        with self._tx() as db:
            cur = db.execute("INSERT INTO requests (ts, actor, op, status) VALUES (?,?,?,?)",
                             (time.time(), actor, "scan", "pending"))
        return int(cur.lastrowid or 0)

    def take_requests(self) -> list[dict]:
        with self._tx(immediate=True) as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM requests WHERE status='pending' ORDER BY id")]
            db.execute("UPDATE requests SET status='taken' WHERE status='pending'")
        return [r for r in rows if r["op"] == "scan"]

    def pending_requests(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM requests WHERE status='pending'").fetchone()[0])
