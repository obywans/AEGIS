"""Web dashboard and JSON API (FastAPI). Binds to 127.0.0.1 by default and needs a token.

The web side is read-and-explain only: it can scan and analyse, but defensive actions stay in the
root CLI. This keeps the network-facing part without power over the system (least privilege).
"""

from __future__ import annotations

import hmac
import os
import secrets
import time
from importlib import resources
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, engine, guide, intelligence, report
from .i18n import S

WEB = Path(str(resources.files("aegis").joinpath("web")))
COOKIE = "aegis_session"


def ensure_token(cfg) -> str:
    p = cfg.data_dir / "token"
    if not p.is_file():
        p.write_text(secrets.token_urlsafe(32))
        p.chmod(0o600)
    return p.read_text().strip()


def create_app(cfg, store) -> FastAPI:
    token = os.environ.get("AEGIS_TOKEN") or ensure_token(cfg)
    app = FastAPI(title="A.E.G.I.S.", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
    tpl = Jinja2Templates(directory=str(WEB / "templates"))  # autoescape on: evidence text is untrusted
    tpl.env.filters["dt"] = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(float(ts)))

    def authed(req: Request) -> bool:
        got = req.cookies.get(COOKIE) or req.headers.get("authorization", "").removeprefix("Bearer ").strip()
        return bool(got) and hmac.compare_digest(got, token)

    @app.middleware("http")
    async def guard(req: Request, call_next):
        path = req.url.path
        public = path in ("/login", "/healthz") or path.startswith("/static/")
        if not public and not authed(req):
            if path.startswith("/api/"):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
        if req.method == "POST" and not path.startswith("/api/") and path != "/login":
            origin = req.headers.get("origin")
            if origin and origin.split("://", 1)[-1] != req.headers.get("host"):
                return PlainTextResponse("bad origin", status_code=403)
        resp = await call_next(req)
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self'; style-src 'self'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    def lang(req: Request) -> str:
        return req.cookies.get("lang") if req.cookies.get("lang") in S else "en"

    def page(req: Request, name: str, **ctx):
        lg = lang(req)
        return tpl.TemplateResponse(req, name, {"t": S[lg], "lang": lg, "version": __version__, **ctx})

    def status_info():
        scans = store.scans(1)
        open_f = store.findings("open")
        bad = any(f["severity"] in ("high", "critical") for f in open_f)
        return {"scanned": bool(scans), "bad": bad, "open": len(open_f), "last": scans[0] if scans else None}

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
        if not hmac.compare_digest(token_in.strip(), token):
            time.sleep(1)
            return page(req, "login.html", error=True)
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=req.url.scheme == "https")
        return resp

    @app.get("/logout")
    def logout():
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    @app.get("/lang/{code}")
    def set_lang(code: str, req: Request):
        resp = RedirectResponse(req.headers.get("referer") or "/", status_code=303)
        if code in S:
            resp.set_cookie("lang", code, samesite="strict")
        return resp

    @app.get("/", response_class=HTMLResponse)
    def dashboard(req: Request):
        host = (store.get_baseline("last_host") or {})
        return page(req, "dashboard.html", st=status_info(), host=host, scans=store.scans(10),
                    top=store.findings("open")[:5])

    @app.post("/scan")
    def scan_now():
        try:
            engine.scan(cfg, store, "web")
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
        return guide.build(get_f(fid), lang_, analysis=store.analysis(fid))

    @app.post("/api/scan")
    def api_scan():
        try:
            summary, _ = engine.scan(cfg, store, "api")
        except NotImplementedError as e:
            raise HTTPException(501, str(e)) from e
        return summary

    @app.get("/api/report", response_class=PlainTextResponse)
    def api_report(lang_: str = "en", simple: bool = False):
        return report.build(store, lang_, simple)

    @app.get("/api/audit/verify")
    def api_audit_verify():
        ok, n, bad = store.audit_verify()
        return {"ok": ok, "entries": n, "first_bad": bad}

    return app
