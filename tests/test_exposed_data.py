"""R-DATA-001: the collector finds risky names in web folders and never reads content."""

import os

from aegis import detect
from aegis.collectors.exposed import classify, exposed_data
from tests.conftest import snapshot


def make(root, rel, data=b"x"):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def test_finds_secrets_repositories_and_backups(tmp_path):
    make(tmp_path, "site/.env", b"DB_PASSWORD=do-not-read")
    make(tmp_path, "site/db/dump.sql")
    make(tmp_path, "site/.git/config")
    make(tmp_path, "site/keys/server.key")
    kinds = {os.path.relpath(h["path"], tmp_path): h["kind"] for h in exposed_data([str(tmp_path)])}
    assert kinds == {"site/.env": "secret", "site/db/dump.sql": "backup", "site/.git": "repository",
                     "site/keys/server.key": "secret"}


def test_does_not_flag_normal_site_files(tmp_path):
    for rel in ("index.html", "style.css", "img/logo.png", "downloads/manual.zip", "certs/public.pem", "app.js",
                "docs/environment.md"):
        make(tmp_path, rel)
    assert exposed_data([str(tmp_path)]) == []


def test_pem_private_hint_and_backup_archives():
    assert classify("private.pem") == "secret" and classify("server.pem") is None
    assert classify("site-backup.tar.gz") == "backup" and classify("photos.zip") is None


def test_never_reads_content_or_follows_links(tmp_path):
    outside = tmp_path / "outside"
    make(outside, "secret.key")
    web = tmp_path / "web"
    web.mkdir()
    (web / "link").symlink_to(outside)
    (web / ".env").write_bytes(b"x")
    hits = exposed_data([str(web)])
    assert [h["kind"] for h in hits] == ["secret"] and "content" not in hits[0]
    assert exposed_data([str(web / "link")]) == []  # a root that is a link is skipped


def test_limits_hits_and_missing_root(tmp_path):
    for i in range(80):
        make(tmp_path, f"a/{i}.sql")
    assert len(exposed_data([str(tmp_path), "/nonexistent-web-root"])) == 50


def test_finding_has_evidence_and_attack(cfg, tmp_path):
    make(tmp_path, ".env")
    snap = snapshot(exposed_data=exposed_data([str(tmp_path)]))
    f = [x for x in detect.run(snap, None, cfg, set()) if x.rule_id == "R-DATA-001"]
    assert len(f) == 1 and f[0].severity == "high" and f[0].attack == ["T1552.001"] and f[0].evidence
