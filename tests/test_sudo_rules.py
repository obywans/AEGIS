from aegis.collectors.linux import parse_sudoers

CLOUD = "ubuntu ALL=(ALL) NOPASSWD:ALL"


def test_nopasswd_all_is_found():
    assert parse_sudoers(CLOUD) == [{"who": "ubuntu", "rule": CLOUD}]


def test_group_rule_and_continuation_line():
    got = parse_sudoers("%wheel ALL=(ALL:ALL) \\\n  NOPASSWD: ALL\n")
    assert [r["who"] for r in got] == ["%wheel"]


def test_password_is_still_required():
    assert parse_sudoers("%sudo ALL=(ALL:ALL) ALL\nana ALL=(ALL) PASSWD: ALL\n") == []


def test_nopasswd_for_a_short_command_list_is_not_reported():
    assert parse_sudoers("ana ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/apt update\n") == []


def test_tag_reset_by_passwd():
    assert parse_sudoers("ana ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL\n") == []


def test_comments_defaults_aliases_and_root_are_ignored():
    text = "# ana ALL=(ALL) NOPASSWD: ALL\nDefaults !authenticate\nCmnd_Alias X = /bin/ls\nroot ALL=(ALL) NOPASSWD: ALL\n"
    assert parse_sudoers(text) == []


def test_trailing_comment_is_cut():
    assert len(parse_sudoers(CLOUD + "  # cloud image")) == 1
