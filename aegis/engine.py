"""Pipeline: collect -> detect -> store. Also the verification step after a defensive action."""

from __future__ import annotations

from collections import Counter

from . import detect, shield
from .collectors import collect


def scan(cfg, store, actor: str = "cli", snap: dict | None = None) -> tuple[dict, list]:
    snap = snap or collect(cfg)
    full = bool(snap["host"].get("is_root", True))  # without root some files, sockets and logs are not visible
    base = store.get_baseline("system")
    created = base is None and full
    if created:  # first run: the current state becomes the reference state (see docs/USER_GUIDE.md)
        base = detect.make_baseline(snap)
        store.set_baseline("system", base)
    findings = detect.run(snap, base, cfg, detect.load_iocs(cfg.ioc_file))
    delta = store.upsert_findings(findings, snap["collected_at"], resolve=full)
    open_f = store.findings("open")
    summary = {
        "host": snap["host"], "resources": snap["resources"], "updates": snap.get("updates"),
        "auth_source": snap["auth_source"], "collect_seconds": snap.get("collect_seconds"),
        "baseline_created": created, "partial": not full, "detected": len(findings),
        "open_by_severity": dict(Counter(f["severity"] for f in open_f)),
        "new": delta["new"], "resolved": delta["resolved"],
        "counts": {"processes": len(snap["processes"]), "listeners": len(snap["listeners"]),
                   "connections": len(snap["connections"]), "auth_events": len(snap["auth_events"])},
    }
    store.add_scan(snap["collected_at"], summary)
    store.set_baseline("last_host", {"host": snap["host"], "resources": snap["resources"]})
    store.audit(actor, "scan", {k: summary[k] for k in ("detected", "open_by_severity", "new", "resolved",
                                                        "baseline_created", "partial")})
    return summary, findings


def accept_baseline(cfg, store, actor: str = "cli", snap: dict | None = None) -> dict:
    snap = snap or collect(cfg)
    base = detect.make_baseline(snap)
    store.set_baseline("system", base)
    store.audit(actor, "baseline.accept", {"files": len(base["files"]), "listeners": base["listeners"],
                                           "uid0": base["uid0"]})
    return base


def verify(cfg, store, finding_id: str, actor: str = "cli", snap: dict | None = None) -> dict:
    f = store.finding(finding_id)
    if not f:
        raise KeyError(finding_id)
    snap = snap or collect(cfg)
    current = {x.id for x in detect.run(snap, store.get_baseline("system"), cfg, detect.load_iocs(cfg.ioc_file))}
    still = finding_id in current
    actions = [a for a in store.actions(finding_id) if a["status"] == "applied"]
    checks = [{"action": a["id"], "kind": a["kind"], "ok": shield.verify_action(a)} for a in actions]
    for c in checks:
        store.update_action(c["action"], verified="pass" if c["ok"] else "fail")
    if not still:
        status = "resolved"
    elif checks and all(c["ok"] for c in checks):
        status = "mitigated"  # the condition is still visible (e.g. old log lines) but the defence holds
    else:
        status = "open"
    store.set_status(finding_id, status)
    result = {"finding": finding_id, "condition_still_detected": still, "action_checks": checks, "status": status}
    store.audit(actor, "verify", result)
    return result
