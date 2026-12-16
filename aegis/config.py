"""Configuration. Defaults work with no file; /etc/aegis/config.toml or $AEGIS_CONFIG overrides them."""

from __future__ import annotations

import os
import platform
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_WATCH = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
    "/etc/crontab", "/etc/ld.so.preload", "/root/.ssh/authorized_keys", "/etc/hosts",
]
# macOS: accounts live in Directory Services; root's home is /var/root; launchd items are watched separately
DEFAULT_WATCH_MACOS = [
    "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/pam.d/sudo", "/etc/pam.d/sshd", "/etc/hosts", "/etc/crontab",
    "/var/root/.ssh/authorized_keys", "/etc/passwd", "/etc/group",
]
# Folders that a web server usually serves. R-DATA-001 looks here for files that should not be public.
DEFAULT_WEB_ROOTS = ["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"]
DEFAULT_WEB_ROOTS_MACOS = ["/Library/WebServer/Documents", "/opt/homebrew/var/www", "/usr/local/var/www"]
IS_MAC = platform.system() == "Darwin"


@dataclass
class LLMConfig:
    enabled: bool = True
    host: str = "http://127.0.0.1:11434"  # Ollama
    model: str = "llama3.2:3b"
    timeout: int = 60
    allow_remote: bool = False  # privacy: data leaves the machine only with explicit consent


@dataclass
class Config:
    data_dir: Path = Path("/Library/Application Support/AEGIS" if IS_MAC else "/var/lib/aegis")
    watch_paths: list[str] = field(default_factory=lambda: list(DEFAULT_WATCH_MACOS if IS_MAC else DEFAULT_WATCH))
    auth_logs: list[str] = field(default_factory=lambda: ["/var/log/auth.log", "/var/log/secure"])
    web_roots: list[str] = field(default_factory=lambda: list(DEFAULT_WEB_ROOTS_MACOS if IS_MAC else DEFAULT_WEB_ROOTS))
    bruteforce_threshold: int = 5
    ioc_file: Path | None = None
    llm: LLMConfig = field(default_factory=LLMConfig)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "aegis.db"


def load(path: str | None = None) -> Config:
    path = path or os.environ.get("AEGIS_CONFIG", "/etc/aegis/config.toml")
    cfg = Config()
    p = Path(path)
    if p.is_file():
        raw = tomllib.loads(p.read_text())
        for key in ("watch_paths", "auth_logs", "bruteforce_threshold", "web_roots"):
            if key in raw:
                setattr(cfg, key, raw[key])
        if "data_dir" in raw:
            cfg.data_dir = Path(raw["data_dir"])
        if "ioc_file" in raw:
            cfg.ioc_file = Path(raw["ioc_file"])
        for k, v in raw.get("llm", {}).items():
            setattr(cfg.llm, k, v)
    if os.environ.get("AEGIS_HOME"):  # the environment wins over the file, so a test folder never touches the real data
        cfg.data_dir = Path(os.environ["AEGIS_HOME"])
    cfg.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return cfg
