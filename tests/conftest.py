import time

import pytest

from aegis import shield
from aegis.config import DEFAULT_WATCH, Config, LLMConfig
from aegis.storage import Store


def snapshot(**over):
    snap = {
        "collected_at": time.time(),
        "host": {"hostname": "lab", "os": "linux", "kernel": "6.1", "distro": "Debian", "family": "debian", "is_root": True},
        "resources": {"cpu_percent": 3.0, "mem_percent": 20.0, "load": [0, 0, 0], "disks": [{"mount": "/", "percent": 40}]},
        "processes": [{"pid": 100, "ppid": 1, "name": "sshd", "exe": "/usr/sbin/sshd", "cmdline": "sshd", "user": "root",
                       "started": 1.0}],
        "listeners": [{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "pid": 100, "process": "sshd"}],
        "connections": [],
        "auth_events": [],
        "auth_source": "/var/log/auth.log",
        "files": {"/etc/passwd": {"sha256": "aa", "mode": "0o644", "uid": 0, "size": 10},
                  "/etc/crontab": {"sha256": "bb", "mode": "0o644", "uid": 0, "size": 10},
                  "/etc/ld.so.preload": None},
        "users": [{"name": "root", "uid": 0, "shell": "/bin/bash"}, {"name": "ana", "uid": 1000, "shell": "/bin/bash"}],
        "empty_passwords": [],
        "sshd": {"permitrootlogin": "prohibit-password", "passwordauthentication": "no", "permitemptypasswords": "no"},
        "updates": {"manager": "apt", "total": 0, "security": 0, "security_packages": [], "note": ""},
    }
    snap.update(over)
    return snap


@pytest.fixture(autouse=True)
def linux_shield(monkeypatch):
    """The shield tests describe Linux (nftables, systemctl). macOS tests switch this on themselves."""
    monkeypatch.setattr(shield, "IS_MAC", False)


@pytest.fixture
def cfg(tmp_path):
    return Config(data_dir=tmp_path, watch_paths=list(DEFAULT_WATCH), llm=LLMConfig(enabled=False))


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")
