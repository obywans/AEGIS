"""Gate 4: audit log tampering. Each attack edits the SQLite file directly, like a local attacker would."""

import json
import shutil
import subprocess

import pytest

from aegis import cli
from aegis.storage import Store, check_chain, row_hash


@pytest.fixture
def s(tmp_path):
    st = Store(tmp_path / "a.db")
    for i in range(8):
        st.audit("t", "e", {"i": i})
    return st


def sql(s, q, *a):
    s.db.execute(q, a)
    s.db.commit()


def bad(s):
    r = s.audit_check()
    assert not r["ok"]
    return r["first_bad"], r["reason"]


def test_intact_chain(s):
    assert s.audit_check() == {"ok": True, "entries": 8, "first_bad": None, "reason": ""}


def test_one_byte_changed(s):
    sql(s, "UPDATE audit SET detail='{\"i\": 9}' WHERE seq=4")
    assert bad(s)[0] == 4


def test_line_deleted_in_the_middle(s):
    sql(s, "DELETE FROM audit WHERE seq=5")
    assert bad(s) == (6, "gap: row 5 is missing")


def test_reordered_rows(s):
    rows = {r["seq"]: r for r in s.audit_rows(100)}
    for seq, other in ((3, 6), (6, 3)):
        r = rows[other]
        sql(s, "UPDATE audit SET ts=?, actor=?, event=?, detail=? WHERE seq=?", r["ts"], r["actor"], r["event"],
            json.dumps(r["detail"], sort_keys=True), seq)
    assert bad(s)[0] == 3


def test_timestamp_changed(s):
    sql(s, "UPDATE audit SET ts=ts+3600 WHERE seq=2")
    assert bad(s)[0] == 2


def test_record_substituted_with_its_own_valid_hash(s):
    row = dict(s.db.execute("SELECT * FROM audit WHERE seq=3").fetchone())
    row["detail"] = '{"i": "forged"}'
    sql(s, "UPDATE audit SET detail=?, hash=? WHERE seq=3", row["detail"], row_hash(row["prev"], row))
    assert bad(s) == (4, "link to the previous row is wrong")


def test_invalid_hash_reference(s):
    sql(s, "UPDATE audit SET prev=? WHERE seq=7", "f" * 64)
    assert bad(s)[0] == 7


def test_truncation_needs_an_anchor(s, tmp_path):
    anchor = s.audit_export()
    sql(s, "DELETE FROM audit WHERE seq>=7")
    assert s.audit_check()["ok"]  # documented limit: the chain alone cannot see a cut at the end
    v = s.verify_against(anchor)
    assert not v["ok"] and v["first_bad"] == 7


def test_full_rebuild_by_attacker_is_caught_by_anchor(s):
    anchor = s.audit_export()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM audit ORDER BY seq")]
    prev = "0" * 64
    for r in rows:  # attacker rewrites one event and recomputes every hash
        if r["seq"] == 2:
            r["event"] = "nothing-happened"
        r["prev"], r["hash"] = prev, row_hash(prev, r)
        prev = r["hash"]
        sql(s, "UPDATE audit SET event=?, prev=?, hash=? WHERE seq=?", r["event"], r["prev"], r["hash"], r["seq"])
    assert s.audit_check()["ok"]
    assert s.verify_against(anchor)["first_bad"] == 2


def test_anchor_allows_new_entries(s):
    anchor = s.audit_export()
    s.audit("t", "later", {})
    v = s.verify_against(anchor)
    assert v["ok"] and v["after_anchor"] == 1


def test_damaged_anchor_is_refused(s):
    anchor = s.audit_export()
    anchor["rows"][2]["detail"] = "{}"
    assert "anchor file itself" in s.verify_against(anchor)["reason"]
    assert not check_chain([{"seq": 1}])["ok"]  # malformed export rows


def test_cli_export_and_verify(s, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path))
    shutil.copy(s.path, tmp_path / "aegis.db")
    out = tmp_path / "anchor.json"
    cli.main(["audit", "--export", str(out)])
    with pytest.raises(SystemExit) as e:
        cli.main(["audit", "--verify", "--anchor", str(out)])
    assert e.value.code == 0 and "anchor" in capsys.readouterr().out
    with pytest.raises(FileExistsError):
        cli.main(["audit", "--export", str(out)])  # an anchor is never overwritten
    con = Store(tmp_path / "aegis.db")
    sql(con, "DELETE FROM audit WHERE seq>=8")
    with pytest.raises(SystemExit) as e:
        cli.main(["audit", "--verify", "--anchor", str(out)])
    assert e.value.code == 2 and "MISMATCH" in capsys.readouterr().out


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH ssh-keygen")
def test_documented_signature_procedure(s, tmp_path):
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    exp = tmp_path / "export.json"
    exp.write_text(json.dumps(s.audit_export()))
    subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-n", "aegis-audit", "-f", str(key), str(exp)], check=True,
                   capture_output=True)
    signers = tmp_path / "allowed"
    signers.write_text("aegis " + (tmp_path / "k.pub").read_text())

    def check():
        with open(exp, "rb") as fh:
            return subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "aegis", "-n", "aegis-audit",
                                   "-s", f"{exp}.sig"], stdin=fh, capture_output=True).returncode

    assert check() == 0
    exp.write_text(exp.read_text().replace('"e"', '"x"', 1))
    assert check() != 0
