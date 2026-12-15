"""SQLite storage: findings, scans, actions, baseline and a hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import sqlite3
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
"""

GENESIS = "0" * 64


class Store:
    def __init__(self, path: Path | str):
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        try:
            Path(path).chmod(0o600)
        except OSError:
            pass

    # ---- audit (tamper-evident: each row hashes the previous row) ----
    def audit(self, actor: str, event: str, detail: dict) -> None:
        row = self.db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        ts = time.time()
        body = json.dumps(detail, sort_keys=True, default=str)
        h = hashlib.sha256(f"{prev}|{ts!r}|{actor}|{event}|{body}".encode()).hexdigest()
        self.db.execute("INSERT INTO audit (ts, actor, event, detail, prev, hash) VALUES (?,?,?,?,?,?)",
                        (ts, actor, event, body, prev, h))
        self.db.commit()

    def audit_verify(self) -> tuple[bool, int, int | None]:
        """Returns (ok, rows checked, first bad seq)."""
        prev, n = GENESIS, 0
        for r in self.db.execute("SELECT * FROM audit ORDER BY seq"):
            n += 1
            h = hashlib.sha256(f"{prev}|{r['ts']!r}|{r['actor']}|{r['event']}|{r['detail']}".encode()).hexdigest()
            if r["prev"] != prev or r["hash"] != h:
                return False, n, r["seq"]
            prev = r["hash"]
        return True, n, None

    def audit_rows(self, limit: int = 200) -> list[dict]:
        rows = self.db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))
        return [dict(r) | {"detail": json.loads(r["detail"])} for r in rows]

    # ---- findings ----
    def upsert_findings(self, findings: list[Finding], scan_ts: float) -> dict:
        """Store current findings. Open findings not seen in this scan become 'resolved'."""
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
            if r["id"] not in seen:
                resolved.append(r["id"])
                self.db.execute("UPDATE findings SET status='resolved' WHERE id=?", (r["id"],))
        self.db.commit()
        return {"new": new, "resolved": resolved}

    def set_status(self, finding_id: str, status: str) -> None:
        self.db.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
        self.db.commit()

    def findings(self, status: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM findings", ()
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
        self.db.execute("INSERT INTO scans (ts, summary) VALUES (?,?)", (ts, json.dumps(summary)))
        self.db.commit()

    def scans(self, limit: int = 30) -> list[dict]:
        rows = self.db.execute("SELECT * FROM scans ORDER BY ts DESC LIMIT ?", (limit,))
        return [{"ts": r["ts"], **json.loads(r["summary"])} for r in rows]

    # ---- baseline ----
    def get_baseline(self, key: str):
        r = self.db.execute("SELECT body FROM baseline WHERE key=?", (key,)).fetchone()
        return json.loads(r["body"]) if r else None

    def set_baseline(self, key: str, body) -> None:
        self.db.execute("INSERT OR REPLACE INTO baseline VALUES (?,?,?)", (key, json.dumps(body), time.time()))
        self.db.commit()

    # ---- actions ----
    def add_action(self, finding_id: str | None, kind: str, params: dict, status: str, rollback: dict) -> int:
        cur = self.db.execute(
            "INSERT INTO actions (ts, finding_id, kind, params, status, rollback, verified) VALUES (?,?,?,?,?,?,?)",
            (time.time(), finding_id, kind, json.dumps(params), status, json.dumps(rollback), ""))
        self.db.commit()
        return cur.lastrowid

    def update_action(self, action_id: int, **cols) -> None:
        for k, v in cols.items():
            if k not in ("status", "verified"):
                raise ValueError(k)
            self.db.execute(f"UPDATE actions SET {k}=? WHERE id=?", (v, action_id))  # noqa: S608 - k is whitelisted
        self.db.commit()

    def actions(self, finding_id: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM actions", ()
        if finding_id:
            q, args = q + " WHERE finding_id=?", (finding_id,)
        rows = self.db.execute(q + " ORDER BY id DESC", args)
        return [dict(r) | {"params": json.loads(r["params"]), "rollback": json.loads(r["rollback"])} for r in rows]

    def action(self, action_id: int) -> dict | None:
        r = self.db.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
        return dict(r) | {"params": json.loads(r["params"]), "rollback": json.loads(r["rollback"])} if r else None

    # ---- analyses ----
    def save_analysis(self, finding_id: str, body: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO analyses VALUES (?,?,?)", (finding_id, time.time(), json.dumps(body)))
        self.db.commit()

    def analysis(self, finding_id: str) -> dict | None:
        r = self.db.execute("SELECT body FROM analyses WHERE finding_id=?", (finding_id,)).fetchone()
        return json.loads(r["body"]) if r else None
