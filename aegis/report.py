"""AEGIS REPORT: technical and simple security reports in Markdown (and JSON through the API)."""

from __future__ import annotations

import time

from . import guide

L = {
    "en": {"title": "A.E.G.I.S. security report", "status": "Protection status", "ok": "No open high or critical findings",
           "bad": "Action needed: open high or critical findings", "device": "Device", "open": "Open findings",
           "actions": "Actions taken", "history": "History (last scans)", "rec": "Recommendations", "none": "None",
           "vuln": "Vulnerabilities", "generated": "Generated", "simple_intro": "What you need to know:"},
    "es": {"title": "Informe de seguridad A.E.G.I.S.", "status": "Estado de protección",
           "ok": "Sin hallazgos abiertos altos o críticos", "bad": "Acción necesaria: hay hallazgos altos o críticos abiertos",
           "device": "Dispositivo", "open": "Hallazgos abiertos", "actions": "Acciones realizadas",
           "history": "Historial (últimos análisis)", "rec": "Recomendaciones", "none": "Ninguno",
           "vuln": "Vulnerabilidades", "generated": "Generado", "simple_intro": "Lo que necesita saber:"},
}


def _t(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def build(store, lang: str = "en", simple: bool = False) -> str:
    t = L.get(lang, L["en"])
    findings = store.findings()
    open_f = [f for f in findings if f["status"] == "open"]
    bad = any(f["severity"] in ("high", "critical") for f in open_f)
    host = (store.get_baseline("last_host") or {}).get("host", {})
    out = [f"# {t['title']}", f"{t['generated']}: {_t(time.time())}", "",
           f"## {t['status']}", ("🔴 " + t["bad"]) if bad else ("🟢 " + t["ok"]), "",
           f"## {t['device']}", f"- {host.get('hostname', '?')} - {host.get('distro', '?')} - kernel {host.get('kernel', '?')}", ""]
    out.append(f"## {t['open']} ({len(open_f)})")
    if not open_f:
        out.append(t["none"])
    for f in open_f:
        sev = guide.SEV_TEXT[lang if lang in ("en", "es") else "en"][f["severity"]]
        if simple:
            out.append(f"- **{sev}**: {guide.KB[f['rule_id']]['simple'][lang if lang in ('en', 'es') else 'en']}")
        else:
            out.append(f"- [{sev}] {f['title']} - {f['rule_id']} - {round(f['confidence'] * 100)}% - "
                       f"{f['classification']} - ATT&CK {', '.join(f['attack']) or '-'} - `{f['id']}`")
    vulns = [f for f in open_f if f["classification"] == "vulnerability"]
    out += ["", f"## {t['vuln']}", *(f"- {f['title']}" for f in vulns)] if vulns else []
    acts = store.actions()
    out += ["", f"## {t['actions']} ({len(acts)})"]
    out += [f"- #{a['id']} {a['kind']} {a['params'].get('ip') or a['params'].get('path') or a['params'].get('pid') or ''}"
            f" - {a['status']} - verified: {a['verified'] or '-'}" for a in acts] or [t["none"]]
    out += ["", f"## {t['rec']}"]
    recs = []
    for f in open_f[:10]:
        step = guide.build(f, lang)["6_steps"][0]
        recs.append(f"- {f['title']}: {step['text']}" + ("" if simple else f" `{step['command']}`"))
    out += recs or [t["none"]]
    if not simple:
        out += ["", f"## {t['history']}", "| time | open by severity | new | resolved |", "|---|---|---|---|"]
        for s in store.scans(10):
            out.append(f"| {_t(s['ts'])} | {s['open_by_severity']} | {len(s['new'])} | {len(s['resolved'])} |")
    return "\n".join(out) + "\n"
