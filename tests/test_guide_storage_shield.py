import os

import pytest

from aegis import guide, shield
from aegis.guide import KB
from aegis.models import Evidence, Finding
from aegis.storage import Store


def F(rule, entity, ev=None):
    return Finding(rule, "t", "high", 0.5, "suspicious", entity, ev or [Evidence("x", {"a": 1})]).to_dict()


def test_every_rule_has_a_complete_guide_in_both_languages():
    ents = {"R-AUTH-001": {"ip": "203.0.113.1"}, "R-AUTH-002": {"ip": "203.0.113.1", "user": "ana"},
            "R-PROC-001": {"pid": 5, "exe": "/tmp/x"}, "R-PROC-002": {"pid": 5, "exe": "/tmp/x (deleted)"},
            "R-NET-001": {"listener": "tcp/4444"}, "R-NET-002": {"ip": "192.0.2.1"}, "R-FIM-001": {"path": "/etc/crontab"},
            "R-ACC-001": {"user": "toor"}, "R-ACC-002": {"user": "g"}, "R-CFG-001": {"setting": "x"},
            "R-CFG-002": {"setting": "x"}, "R-CFG-003": {"path": "/etc/passwd"}, "R-VULN-001": {"updates": "apt"},
            "R-CFG-005": {"who": "ana", "file": "/etc/sudoers.d/90-ana"},
            "R-RES-001": {"mount": "/"}, "R-CFG-004": {"setting": "firewall"},
            "R-PERS-001": {"path": "/Library/LaunchDaemons/x.plist"},
            "R-DATA-001": {"path": "/var/www/html/.env"}}
    assert set(ents) == set(KB)
    for rule, ent in ents.items():
        for lang in ("en", "es"):
            for family in ("debian", "darwin"):
                g = guide.build(F(rule, ent), lang, family)
                keys = [k for k in g if k[0].isdigit()]
                assert len(keys) == 10, rule
                assert g["6_steps"] and "{" not in guide.to_markdown(g).replace("{ ", "").split("## 2.")[0]


def test_untrusted_values_are_quoted_or_validated():
    g = guide.build(F("R-PROC-001", {"pid": 5, "exe": "/tmp/a; rm -rf / #"}), "en")
    assert "'/tmp/a; rm -rf / #'" in g["6_steps"][1]["command"]
    with pytest.raises(ValueError):
        guide.build(F("R-AUTH-001", {"ip": "1.2.3.4; reboot"}), "en")


def test_audit_chain_detects_tampering(tmp_path):
    s = Store(tmp_path / "a.db")
    for i in range(5):
        s.audit("t", "e", {"i": i})
    assert s.audit_verify() == (True, 5, None)
    s.db.execute("UPDATE audit SET detail='{\"i\": 99}' WHERE seq=3")
    s.db.commit()
    ok, _, bad = s.audit_verify()
    assert not ok and bad == 3


def test_finding_lifecycle(tmp_path):
    s = Store(tmp_path / "a.db")
    f = Finding("R-RES-001", "disk", "low", 0.9, "anomaly", {"mount": "/"}, [Evidence("r", {})])
    assert s.upsert_findings([f], 1.0)["new"] == [f.id]
    assert s.upsert_findings([], 2.0)["resolved"] == [f.id]
    assert s.finding(f.id)["status"] == "resolved"


def test_shield_refuses_dangerous_targets(tmp_path):
    for ip in ("127.0.0.1", "0.0.0.0", "::1"):
        with pytest.raises(shield.ShieldError):
            shield.plan_block_ip(ip)
    with pytest.raises(shield.ShieldError):
        shield.plan_block_ip("10.0.0.5")
    assert shield.plan_block_ip("10.0.0.5", allow_private=True)["params"]["set"] == "blocklist4"
    with pytest.raises(ValueError):
        shield.plan_block_ip("1.2.3.4 }; flush ruleset")
    with pytest.raises(shield.ShieldError):
        shield.plan_suspend(1)
    p = tmp_path / "link"
    p.symlink_to("/etc/hosts")
    with pytest.raises(shield.ShieldError):
        shield.plan_quarantine(str(p), tmp_path)


def test_dry_run_changes_nothing_and_is_audited(tmp_path):
    s = Store(tmp_path / "a.db")
    res = shield.execute(s, shield.plan_block_ip("203.0.113.7", allow_private=True), None, confirm=False, actor="t")
    assert res["dry_run"] and s.actions() == []
    assert s.audit_rows()[0]["event"] == "shield.plan"


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root path")
def test_execute_needs_root(tmp_path):
    s = Store(tmp_path / "a.db")
    with pytest.raises(shield.ShieldError):
        shield.execute(s, shield.plan_block_ip("203.0.113.7", allow_private=True), None, confirm=True, actor="t")
