"""Web dashboard and JSON API (FastAPI). Binds to 127.0.0.1 by default and needs a token.

The web side is read-and-explain only. Defensive actions stay in the root CLI. When the dashboard
does not run as root (the packaged service runs as user 'aegis'), a scan button only queues a request
that the root monitor ('aegis watch') runs: the dashboard never gets root power (least privilege).
"""

from __future__ import annotations

import collections
import contextlib
import hmac
import os
import secrets
import stat
import time
from importlib import resources
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, engine, guide, intelligence, report
from .i18n import S
from .storage import BaselineError

WEB = Path(str(resources.files("aegis").joinpath("web")))
COOKIE = "aegis_session"
SESSION_TTL = 12 * 3600
LOGIN_WINDOW, LOGIN_MAX_FAILS = 60.0, 10


def ensure_token(cfg) -> str:
    p = cfg.data_dir / "token"
    # Shared install (setgid data folder, group 'aegis'): the unprivileged dashboard must read the token
    shared = bool(os.stat(cfg.data_dir).st_mode & stat.S_ISGID)
    with contextlib.suppress(FileExistsError):  # created private in one step: no umask window
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o640 if shared else 0o600)  # exact mode, whatever the umask
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(32))
    return p.read_text().strip()


def create_app(cfg, store) -> FastAPI:
    token = os.environ.get("AEGIS_TOKEN") or ensure_token(cfg)
    app = FastAPI(title="A.E.G.I.S.", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
    tpl = Jinja2Templates(directory=str(WEB / "templates"))  # autoescape on: evidence text is untrusted
    tpl.env.filters["dt"] = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(float(ts)))

    def bearer(req: Request) -> str:
        h = req.headers.get("authorization", "")
        return h[7:].strip() if h.startswith("Bearer ") else ""

    sessions: dict[str, float] = {}  # session id -> expiry; the token itself never goes into a cookie
    fails: collections.deque[float] = collections.deque()

    def session_ok(sid: str) -> bool:
        exp = sessions.get(sid)
        if exp is None:
            return False
        if exp < time.time():
            sessions.pop(sid, None)
            return False
        return True

    def authed(req: Request, cookie_ok: bool = True) -> bool:
        got = bearer(req)
        if got:
            return hmac.compare_digest(got.encode(), token.encode())
        return cookie_ok and session_ok(req.cookies.get(COOKIE, ""))

    @app.middleware("http")
    async def guard(req: Request, call_next):
        path = req.url.path
        unsafe = req.method not in ("GET", "HEAD", "OPTIONS")
        if unsafe:
            # Browsers treat another port on 127.0.0.1 as "same site", so SameSite cookies alone do not stop
            # CSRF from a local web page. Check Origin and Sec-Fetch-Site on every state-changing request.
            origin = req.headers.get("origin")
            if origin and origin.split("://", 1)[-1] != req.headers.get("host"):
                return PlainTextResponse("bad origin", status_code=403)
            if req.headers.get("sec-fetch-site") in ("cross-site", "same-site"):
                return PlainTextResponse("bad origin", status_code=403)
        public = path in ("/login", "/healthz") or path.startswith("/static/")
        # API writes need the token in the Authorization header: a browser never adds it by itself
        if not public and not authed(req, cookie_ok=not (unsafe and path.startswith("/api/"))):
            if path.startswith("/api/"):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
        resp = await call_next(req)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self'; style-src 'self'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    def safe_lang(code: str) -> str:
        return code if code in S else "en"

    def lang(req: Request) -> str:
        return safe_lang(req.cookies.get("lang", ""))

    def page(req: Request, name: str, **ctx):
        lg = lang(req)
        return tpl.TemplateResponse(req, name, {"t": S[lg], "lang": lg, "version": __version__, **ctx})

    def status_info():
        scans = store.scans(1)
        open_f = store.findings("open")
        bad = any(f["severity"] in ("high", "critical") for f in open_f)
        last = scans[0] if scans else None
        try:
            base, base_error = store.system_baseline(), None
        except BaselineError as e:
            base, base_error = None, str(e)
        # never show a reassuring state that the data does not support
        limited = bool(last and (last.get("partial") or last.get("baseline_error"))) or base_error is not None
        return {"scanned": bool(scans), "bad": bad, "open": len(open_f), "last": last, "limited": limited,
                "baseline_approved": bool(base and base.get("approved", True)), "baseline_error": base_error,
                "pending_requests": store.pending_requests()}

    def get_f(fid: str) -> dict:
        f = store.finding(fid)
        if not f:
            raise HTTPException(404)
        return f

    # ---------- pages ----------
    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/login", response_class=HTMLResponse)
    def login_form(req: Request):
        return page(req, "login.html", error=False)

    @app.post("/login")
    def login(req: Request, token_in: str = Form(..., alias="token")):
        now = time.time()
        while fails and fails[0] < now - LOGIN_WINDOW:
            fails.popleft()
        if len(fails) >= LOGIN_MAX_FAILS:  # global limit: the dashboard has one user, so this is enough
            resp = page(req, "login.html", error=True, too_many=True)
            resp.status_code = 429
            return resp
        if not hmac.compare_digest(token_in.strip().encode(), token.encode()):
            fails.append(now)
            store.audit("web", "login.failed", {"recent_failures": len(fails)})
            return page(req, "login.html", error=True)
        sid = secrets.token_urlsafe(32)
        sessions[sid] = now + SESSION_TTL
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(COOKIE, sid, httponly=True, samesite="strict", secure=req.url.scheme == "https",
                        max_age=SESSION_TTL)
        return resp

    @app.get("/logout")
    def logout(req: Request):
        sessions.pop(req.cookies.get(COOKIE, ""), None)
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    @app.get("/lang/{code}")
    def set_lang(code: str, req: Request):
        ref = urlparse(req.headers.get("referer") or "")
        same = ref.netloc in ("", req.headers.get("host")) and ref.path.startswith("/") and not ref.path.startswith("//")
        resp = RedirectResponse(ref.path if same else "/", status_code=303)  # never redirect to another site
        if code in S:
            resp.set_cookie("lang", code, samesite="strict")
        return resp

    @app.get("/", response_class=HTMLResponse)
    def dashboard(req: Request):
        host = (store.get_baseline("last_host") or {})
        return page(req, "dashboard.html", st=status_info(), host=host, scans=store.scans(10),
                    top=store.findings("open")[:5])

    def run_or_queue(actor: str) -> dict:
        if os.geteuid() != 0:
            rid = store.request_scan(actor)
            store.audit(actor, "scan.requested", {"request": rid})
            return {"queued": True, "request": rid, "note": "the root monitor (aegis watch) runs the scan"}
        summary, _ = engine.scan(cfg, store, actor)
        return {"queued": False, **summary}

    @app.post("/scan")
    def scan_now():
        try:
            run_or_queue("web")
        except NotImplementedError as e:
            return PlainTextResponse(str(e), status_code=501)
        return RedirectResponse("/", status_code=303)

    @app.get("/threats", response_class=HTMLResponse)
    def threats(req: Request, all: int = 0):  # noqa: A002
        return page(req, "threats.html", rows=store.findings(None if all else "open"), show_all=bool(all))

    @app.get("/finding/{fid}", response_class=HTMLResponse)
    def finding(req: Request, fid: str, mode: str = "basic"):
        f = get_f(fid)
        an = store.analysis(fid)
        g = guide.build(f, lang(req), (store.get_baseline("last_host") or {}).get("host", {}).get("family", "debian"), an)
        return page(req, "finding.html", f=f, g=g, an=an, mode=mode, actions=store.actions(fid), h=guide.HEADINGS[lang(req)])

    @app.post("/finding/{fid}/analyze")
    def analyze(req: Request, fid: str):
        f = get_f(fid)
        res = intelligence.analyze(f, cfg, lang(req))
        store.save_analysis(fid, res)
        store.audit("web", "analyze", {"finding": fid, "source": res["source"]})
        return RedirectResponse(f"/finding/{fid}", status_code=303)

    @app.get("/reports", response_class=HTMLResponse)
    def reports(req: Request, simple: int = 1):
        return page(req, "reports.html", text=report.build(store, lang(req), bool(simple)), simple=bool(simple))

    @app.get("/audit", response_class=HTMLResponse)
    def audit(req: Request):
        ok, n, bad = store.audit_verify()
        return page(req, "audit.html", rows=store.audit_rows(200), ok=ok, n=n, bad=bad)

    @app.get("/privacy", response_class=HTMLResponse)
    def privacy(req: Request):
        return page(req, "privacy.html", cfg=cfg)

    # ---------- JSON API ----------
    @app.get("/api/status")
    def api_status():
        return status_info()

    @app.get("/api/findings")
    def api_findings(status: str | None = None):
        return store.findings(status)

    @app.get("/api/findings/{fid}")
    def api_finding(fid: str):
        return get_f(fid) | {"analysis": store.analysis(fid), "actions": store.actions(fid)}

    @app.get("/api/findings/{fid}/guide")
    def api_guide(fid: str, lang_: str = "en"):
        return guide.build(get_f(fid), safe_lang(lang_), analysis=store.analysis(fid))

    @app.post("/api/scan")
    def api_scan():
        try:
            return run_or_queue("api")
        except NotImplementedError as e:
            raise HTTPException(501, str(e)) from e

    @app.get("/api/report", response_class=PlainTextResponse)
    def api_report(lang_: str = "en", simple: bool = False):
        return report.build(store, safe_lang(lang_), simple)

    @app.get("/api/audit/verify")
    def api_audit_verify():
        ok, n, bad = store.audit_verify()
        return {"ok": ok, "entries": n, "first_bad": bad}

    return app
