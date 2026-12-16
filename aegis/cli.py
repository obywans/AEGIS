"""Command line interface: aegis <command>. Run 'aegis -h' for help."""

from __future__ import annotations

import argparse
import getpass
import json
import shutil
import subprocess
import sys
import time

from . import __version__, config, engine, guide, intelligence, report, shield
from .knowledge import sources
from .storage import Store


def _actor() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except (KeyError, OSError):
        return "cli"


def _family(store) -> str:
    return (store.get_baseline("last_host") or {}).get("host", {}).get("family", "debian")


def _find(store, fid: str) -> dict:
    f = store.finding(fid)
    if f:
        return f
    matches = [x for x in store.findings() if x["id"].startswith(fid)]
    if len(matches) != 1:
        sys.exit(f"finding '{fid}' not found (or ambiguous)")
    return matches[0]


def _print(obj, as_json: bool) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str) if as_json else obj)


def cmd_scan(a, cfg, store):
    summary, findings = engine.scan(cfg, store, _actor())
    if a.json:
        return _print({"summary": summary, "findings": [f.to_dict() for f in findings]}, True)
    print(f"A.E.G.I.S. scan of {summary['host']['hostname']} ({summary['host']['distro']}) "
          f"in {summary['collect_seconds']}s - auth source: {summary['auth_source']}")
    if summary["baseline_created"]:
        print("First run: reference state (baseline) recorded, NOT approved. It is not proof that this system is clean.\n"
              "File and port changes are detected from the next scan. Review: 'aegis baseline'.")
    if summary.get("baseline_error"):
        print(f"WARNING: {summary['baseline_error']}. Change-based rules are off until a person approves a new baseline.")
    if summary.get("partial"):
        print("Note: not running as root. Some processes, sockets and files are not visible. "
              "This partial scan does not close findings and does not create the baseline.")
    for f in sorted(findings, key=lambda f: ["critical", "high", "medium", "low", "info"].index(f.severity)):
        print(f"  [{f.severity:8}] {f.id}  {f.title}  ({f.classification}, {round(f.confidence * 100)}%)")
    print(f"{len(findings)} finding(s). New: {len(summary['new'])}. Resolved: {len(summary['resolved'])}.")


def cmd_findings(a, cfg, store):
    rows = store.findings(None if a.all else "open")
    if a.json:
        return _print(rows, True)
    for f in rows:
        print(f"[{f['status']:9}] [{f['severity']:8}] {f['id']}  {f['title']}")
    if not rows:
        print("No open findings.")


def cmd_show(a, cfg, store):
    _print(_find(store, a.id), True)


def cmd_analyze(a, cfg, store):
    f = _find(store, a.id)
    res = intelligence.analyze(f, cfg, a.lang)
    store.save_analysis(f["id"], res)
    store.audit(_actor(), "analyze", {"finding": f["id"], "source": res["source"], "reason": res.get("reason", "")})
    _print(res, True)


def cmd_guide(a, cfg, store):
    f = _find(store, a.id)
    g = guide.build(f, a.lang, _family(store), store.analysis(f["id"]))
    store.audit(_actor(), "guide", {"finding": f["id"], "lang": a.lang})
    print(json.dumps(g, indent=2, ensure_ascii=False) if a.format == "json" else guide.to_markdown(g))


def cmd_verify(a, cfg, store):
    _print(engine.verify(cfg, store, _find(store, a.id)["id"], _actor()), True)


def cmd_dismiss(a, cfg, store):
    f = _find(store, a.id)
    store.set_status(f["id"], "dismissed")
    store.audit(_actor(), "dismiss", {"finding": f["id"], "reason": a.reason})
    print(f"{f['id']} dismissed")


def cmd_baseline(a, cfg, store):
    if a.history:
        return _print(store.baseline_history(), True)
    if a.diff or a.accept:
        d = engine.baseline_diff(cfg, store)
        _print(d, True)
        if not a.accept:
            return
    if a.accept:
        try:
            b = engine.accept_baseline(cfg, store, _actor())
        except PermissionError as e:
            sys.exit(f"baseline: {e}")
        print(f"Baseline approved: {len(b['files'])} files, {len(b['listeners'])} listeners, uid0={b['uid0']}. "
              "The changes listed above are now part of the reference state.")
        return
    try:
        b = store.system_baseline()
    except Exception as e:  # noqa: BLE001 - BaselineError: show it, do not hide it
        sys.exit(f"baseline: {e}")
    if b is None:
        return _print("no baseline yet: run 'aegis scan' as root", True)
    if not b.get("approved", True):
        print("Baseline recorded automatically on the first scan and NOT approved. It is not proof that the system "
              "was clean. Review 'aegis baseline --diff' and the findings, then run 'aegis baseline --accept'.")
    _print(b, True)


def cmd_shield(a, cfg, store):
    try:
        if a.action == "list":
            return _print(store.actions(), True)
        if a.action == "rollback":
            return _print(shield.rollback(store, a.target_id, _actor()), True)
        if a.action == "block-ip":
            plan = shield.plan_block_ip(a.ip, a.allow_private, cfg.data_dir)
        elif a.action == "suspend":
            plan = shield.plan_suspend(a.pid)
        elif a.action == "quarantine":
            plan = shield.plan_quarantine(a.path, cfg.data_dir)
        else:
            plan = shield.plan_harden_sshd(cfg.data_dir)
        res = shield.execute(store, plan, a.finding, a.confirm, _actor())
    except (shield.ShieldError, ValueError) as e:
        sys.exit(f"shield: {e}")
    if res["dry_run"]:
        print(f"DRY RUN - nothing changed.\nEffect: {res['effect']}\nCommands: {res['commands']}\n"
              f"Undo: {res['rollback']['commands']}\nRun again with --confirm to apply.")
    else:
        _print(res, True)


def cmd_report(a, cfg, store):
    text = report.build(store, a.lang, a.simple)
    store.audit(_actor(), "report", {"lang": a.lang, "simple": a.simple})
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text)
        print(f"written {a.out}")
    else:
        print(text)


def cmd_audit(a, cfg, store):
    if a.export:
        data = store.audit_export()
        with open(a.export, "x") as fh:  # never overwrite an earlier anchor
            json.dump(data, fh)
        store.audit(_actor(), "audit.export", {"file": a.export, "head": data["head"], "count": data["count"]})
        print(f"exported {data['count']} entries, head seq {data['head']['seq']} hash {data['head']['hash']}\n"
              f"Copy {a.export} to another machine. Optional signature: ssh-keygen -Y sign -n aegis-audit -f <key> {a.export}")
        return
    if a.verify:
        r = store.audit_check()
        print(f"audit chain {'OK' if r['ok'] else 'BROKEN at seq ' + str(r['first_bad']) + ': ' + r['reason']} "
              f"({r['entries']} entries)")
        if r["ok"] and a.anchor:
            with open(a.anchor) as fh:
                v = store.verify_against(json.load(fh))
            print(f"anchor {a.anchor}: " + (f"OK ({v['after_anchor']} entries after the anchor)" if v["ok"]
                                            else f"MISMATCH: {v['reason']}"))
            r["ok"] = v["ok"]
        elif r["ok"]:
            print("Note: without --anchor, removal of the last entries or a full rebuild of the chain is not detected.")
        sys.exit(0 if r["ok"] else 2)
    for r in reversed(store.audit_rows(a.limit)):
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))} {r['actor']:16} {r['event']:16} "
              f"{json.dumps(r['detail'], ensure_ascii=False)[:160]}")


def cmd_knowledge(a, cfg, store):
    if a.op == "sync":
        res = sources.sync(cfg.data_dir)
        store.audit(_actor(), "knowledge.sync", {"results": [{k: r.get(k) for k in ("source", "ok", "count")}
                                                             for r in res]})
        return _print(res, True)
    _print(sources.lookup(cfg.data_dir, a.ident), True)


def cmd_scan_file(a, cfg, store):
    tool = shutil.which("clamscan")
    if not tool:
        sys.exit("ClamAV (clamscan) is not installed. Install it: sudo apt-get install clamav")
    r = subprocess.run([tool, "--no-summary", "--", a.path], capture_output=True, text=True, timeout=600)
    verdict = {0: "clean", 1: "infected"}.get(r.returncode, "error")
    store.audit(_actor(), "scan-file", {"path": a.path, "verdict": verdict, "output": r.stdout.strip()[:500]})
    print(f"{verdict}: {r.stdout.strip() or r.stderr.strip()}")
    sys.exit(0 if verdict == "clean" else 1)


REQUEST_GAP = 30.0


def watch_tick(cfg, store, last: float, interval: int, now: float) -> float:
    """One monitor step: scan when the interval passed or the dashboard queued a request. Returns the last scan time."""
    due = now - last >= interval
    if not due and (now - last < REQUEST_GAP or not store.pending_requests()):
        return last  # dashboard requests run at most once every REQUEST_GAP seconds
    reqs = store.take_requests()
    summary, _ = engine.scan(cfg, store, "watch")
    if reqs:
        store.audit("watch", "scan.request.done", {"requests": [r["id"] for r in reqs]})
    for fid in summary["new"]:
        f = store.finding(fid)
        print(f"{time.strftime('%H:%M:%S')} NEW [{f['severity']}] {f['title']}", flush=True)
    return now


def cmd_watch(a, cfg, store):
    print(f"Watching every {a.interval}s (dashboard requests every 5s). Ctrl+C to stop.")
    last = 0.0
    while True:
        try:
            last = watch_tick(cfg, store, last, a.interval, time.time())
        except Exception as e:  # noqa: BLE001 - the monitor must report the error and keep running
            store.audit("watch", "watch.error", {"error": f"{type(e).__name__}: {str(e)[:300]}"})
            print(f"{time.strftime('%H:%M:%S')} ERROR {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            last = time.time()
        time.sleep(5)


def cmd_serve(a, cfg, store):
    import uvicorn

    from .api import create_app, ensure_token
    tok = ensure_token(cfg)
    if a.host not in ("127.0.0.1", "::1", "localhost"):
        print(f"WARNING: the dashboard listens on {a.host}, not only on this computer. It has no TLS. "
              "Use an SSH tunnel or a TLS reverse proxy instead.", file=sys.stderr)
    print(f"Dashboard: http://{a.host}:{a.port}/  - token file: {cfg.data_dir / 'token'}")
    if a.show_token:
        print(f"token: {tok}")
    uvicorn.run(create_app(cfg, store), host=a.host, port=a.port, log_level="warning")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="A.E.G.I.S. - AI Defensive Intelligence for Everyone")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--config", help="config file (default /etc/aegis/config.toml)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="observe the system and detect issues")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("findings", help="list findings")
    s.add_argument("--all", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_findings)
    for name, fn, h in (("show", cmd_show, "show one finding with evidence"),
                        ("verify", cmd_verify, "re-check a finding and its actions")):
        s = sub.add_parser(name, help=h)
        s.add_argument("id")
        s.set_defaults(fn=fn)
    s = sub.add_parser("analyze", help="AI explanation of a finding (local model, safe fallback)")
    s.add_argument("id")
    s.add_argument("--lang", default="en", choices=["en", "es"])
    s.set_defaults(fn=cmd_analyze)
    s = sub.add_parser("guide", help="defensive guide for a finding")
    s.add_argument("id")
    s.add_argument("--lang", default="en", choices=["en", "es"])
    s.add_argument("--format", default="md", choices=["md", "json"])
    s.set_defaults(fn=cmd_guide)
    s = sub.add_parser("dismiss", help="mark a finding as a false positive")
    s.add_argument("id")
    s.add_argument("--reason", default="")
    s.set_defaults(fn=cmd_dismiss)
    s = sub.add_parser("baseline", help="show, compare, approve the reference state; show its history")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--accept", action="store_true", help="approve the current state (shows the differences first)")
    g.add_argument("--diff", action="store_true", help="differences between the current state and the baseline")
    g.add_argument("--history", action="store_true", help="every created or approved baseline")
    s.set_defaults(fn=cmd_baseline)
    s = sub.add_parser("shield", help="defensive actions (dry-run unless --confirm)")
    ss = s.add_subparsers(dest="action", required=True)
    for name, arg in (("block-ip", "ip"), ("suspend", "pid"), ("quarantine", "path"), ("harden-sshd", None)):
        x = ss.add_parser(name)
        if arg:
            x.add_argument(arg, type=int if arg == "pid" else str)
        x.add_argument("--finding")
        x.add_argument("--confirm", action="store_true")
        if name == "block-ip":
            x.add_argument("--allow-private", action="store_true")
    x = ss.add_parser("rollback")
    x.add_argument("target_id", type=int)
    ss.add_parser("list")
    s.set_defaults(fn=cmd_shield)
    s = sub.add_parser("report", help="security report")
    s.add_argument("--lang", default="en", choices=["en", "es"])
    s.add_argument("--simple", action="store_true", help="plain version for non-experts")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_report)
    s = sub.add_parser("audit", help="show or verify the audit log")
    s.add_argument("--verify", action="store_true")
    s.add_argument("--anchor", help="with --verify: compare with an earlier export (detects truncation and rewrite)")
    s.add_argument("--export", help="write all entries and the head hash to a new file (anchor for later checks)")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(fn=cmd_audit)
    s = sub.add_parser("knowledge", help="vulnerability catalogues (network only on 'sync')")
    ks = s.add_subparsers(dest="op", required=True)
    ks.add_parser("sync")
    x = ks.add_parser("lookup")
    x.add_argument("ident", help="CVE or EUVD id")
    s.set_defaults(fn=cmd_knowledge)
    s = sub.add_parser("scan-file", help="malware scan of a file with ClamAV")
    s.add_argument("path")
    s.set_defaults(fn=cmd_scan_file)
    s = sub.add_parser("watch", help="scan in a loop")
    s.add_argument("--interval", type=int, default=300)
    s.set_defaults(fn=cmd_watch)
    s = sub.add_parser("serve", help="web dashboard and API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8742)
    s.add_argument("--show-token", action="store_true")
    s.set_defaults(fn=cmd_serve)
    return p


def main(argv=None) -> None:
    a = parser().parse_args(argv)
    try:
        cfg = config.load(a.config)
        store = Store(cfg.db_path)
    except PermissionError as e:  # the first command a new user types is often 'aegis scan' without sudo
        sys.exit(f"aegis: no access to the data folder ({e.filename}). Run it with sudo, or set AEGIS_HOME to a "
                 "folder that you own (the scan is then partial).")
    try:
        a.fn(a, cfg, store)
    except NotImplementedError as e:
        sys.exit(str(e))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
