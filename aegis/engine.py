"""Pipeline: collect -> detect -> store. Also the verification step after a defensive action."""

from __future__ import annotations

import time
from collections import Counter

from . import detect, shield
from .collectors import collect
from .storage import BaselineError


def _baseline(store) -> tuple[dict | None, str | None]:
    try:
        return store.system_baseline(), None
    except BaselineError as e:
        return None, str(e)


def scan(cfg, store, actor: str = "cli", snap: dict | None = None) -> tuple[dict, list]:
    snap = snap or collect(cfg)
    full = bool(snap["host"].get("is_root", True))  # without root some files, sockets and logs are not visible
    base, base_error = _baseline(store)
    created = base is None and full and base_error is None
    if created:  # first run: the current state becomes the reference state, NOT approved (see docs/USER_GUIDE.md)
        base = detect.make_baseline(snap) | {"approved": False}
        store.set_system_baseline(base, actor, "created")
    if base_error:  # never replace a damaged baseline silently: a person must review and accept
        store.audit(actor, "baseline.error", {"error": base_error})
    findings = detect.run(snap, base, cfg, detect.load_iocs(cfg.ioc_file))
    delta = store.upsert_findings(findings, snap["collected_at"], resolve=full)
    open_f = store.findings("open")
    summary = {
        "host": snap["host"], "resources": snap["resources"], "updates": snap.get("updates"),
        "auth_source": snap["auth_source"], "collect_seconds": snap.get("collect_seconds"),
        "baseline_created": created, "baseline_approved": bool(base and base.get("approved", True)),
        "baseline_error": base_error, "partial": not full, "detected": len(findings),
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
    if not snap["host"].get("is_root", True):
        raise PermissionError("accepting the baseline needs root: a partial view would hide real changes later")
    base = detect.make_baseline(snap) | {"approved": True, "approved_by": actor, "approved_at": time.time()}
    store.set_system_baseline(base, actor, "approved")
    store.audit(actor, "baseline.accept", {"files": len(snap["files"]), "listeners": base["listeners"],
                                           "uid0": base["uid0"]})
    return base


def verify(cfg, store, finding_id: str, actor: str = "cli", snap: dict | None = None) -> dict:
    f = store.finding(finding_id)
    if not f:
        raise KeyError(finding_id)
    snap = snap or collect(cfg)
    current = {x.id for x in detect.run(snap, _baseline(store)[0], cfg, detect.load_iocs(cfg.ioc_file))}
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


def baseline_diff(cfg, store, snap: dict | None = None) -> dict:
    base, err = _baseline(store)
    if err or base is None:
        return {"error": err or "no baseline yet: run 'aegis scan' as root"}
    return detect.baseline_diff(snap or collect(cfg), base)
