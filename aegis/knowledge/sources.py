"""AEGIS KNOWLEDGE: public vulnerability catalogues, fetched only when the user runs 'aegis knowledge sync'.

Source order (project rule): European source first, others as complements. Every file keeps its URL,
fetch time and SHA-256 so data stays traceable.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from pathlib import Path

SOURCES = {
    "euvd-exploited": {
        "url": "https://euvdservices.enisa.europa.eu/api/search?exploited=true&size=100&page={page}",
        "publisher": "ENISA - EU Vulnerability Database, exploited vulnerabilities (primary)",
        "paged": True,
    },
    "cisa-kev": {
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "publisher": "CISA Known Exploited Vulnerabilities (complement)",
    },
}
UA = {"User-Agent": "aegis-defense/0.1 (+open source defensive tool)"}


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - fixed https URLs
        return r.read(50 * 1024 * 1024)


def _paged(url: str, max_pages: int = 100) -> tuple[list, bytes]:
    records: list = []
    for page in range(max_pages):
        data = json.loads(_get(url.format(page=page)))
        records += data["items"]
        if not data["items"] or len(records) >= data["total"]:
            break
        time.sleep(0.5)  # be gentle with the public service
    return records, json.dumps(records).encode()


def sync(data_dir: Path, names: list[str] | None = None) -> list[dict]:
    out_dir = data_dir / "knowledge"
    out_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for name in names or list(SOURCES):
        src = SOURCES[name]
        try:
            if src.get("paged"):
                records, raw = _paged(src["url"])
            else:
                raw = _get(src["url"])
                data = json.loads(raw)
                records = data["vulnerabilities"] if isinstance(data, dict) and "vulnerabilities" in data else data
        except (OSError, ValueError, KeyError) as e:
            results.append({"source": name, "ok": False, "error": str(e)[:200]})
            continue
        meta = {"source": name, "publisher": src["publisher"], "url": src["url"], "fetched_at": time.time(),
                "sha256": hashlib.sha256(raw).hexdigest(), "count": len(records)}
        (out_dir / f"{name}.json").write_text(json.dumps({"meta": meta, "records": records}))
        results.append({"ok": True, **meta})
    return results


def lookup(data_dir: Path, ident: str) -> list[dict]:
    ident = ident.strip().upper()
    hits = []
    for name in SOURCES:
        p = data_dir / "knowledge" / f"{name}.json"
        if not p.is_file():
            continue
        doc = json.loads(p.read_text())
        for r in doc["records"]:
            keys = {str(r.get("id", "")).upper(), str(r.get("cveID", "")).upper()}
            keys |= {a.strip().upper() for a in str(r.get("aliases", "")).split()}
            if ident in keys:
                hits.append({"source": doc["meta"]["publisher"], "fetched_at": doc["meta"]["fetched_at"], "record": r})
    return hits
