"""Exposed data: sensitive files inside folders that a web server usually serves.

Only names, sizes and modes are read. File content is never opened. Symbolic links are not followed.
"""

from __future__ import annotations

import os
import re
import stat

MAX_DEPTH = 6
MAX_ENTRIES = 100_000  # stop a scan of a huge folder tree
MAX_HITS = 50
SKIP_DIRS = {"node_modules", "vendor", ".cache", "__pycache__"}
VCS_DIRS = {".git", ".svn", ".hg"}
SECRET_NAMES = {".env", ".htpasswd", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "wp-config.php.bak"}
SECRET_SUFFIXES = (".key", ".kdbx", ".pfx", ".p12")
SECRET_HINT = re.compile(r"(priv|secret|\bkey\b)", re.I)  # a .pem file can be a public certificate
BACKUP_SUFFIXES = (".sql", ".sql.gz", ".dump", ".bak", ".old", ".orig")
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".7z", ".rar")
ARCHIVE_HINT = re.compile(r"(backup|dump|database|\bdb\b|export|full|site|www)", re.I)  # plain downloads are common


def classify(name: str) -> str | None:
    """Return 'secret', 'backup' or None for a file name; 'repository' is decided by the folder name."""
    low = name.lower()
    if low in SECRET_NAMES or low.endswith(SECRET_SUFFIXES):
        return "secret"
    if low.endswith(".pem") and SECRET_HINT.search(low):
        return "secret"
    if low.endswith(BACKUP_SUFFIXES):
        return "backup"
    if low.endswith(ARCHIVE_SUFFIXES) and ARCHIVE_HINT.search(low):
        return "backup"
    return None


def exposed_data(roots: list[str]) -> list[dict]:
    hits: list[dict] = []
    seen = 0
    for root in roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        stack = [(root, 0)]
        while stack and len(hits) < MAX_HITS and seen < MAX_ENTRIES:
            folder, depth = stack.pop()
            try:
                entries = list(os.scandir(folder))
            except OSError:
                continue
            for e in entries:
                seen += 1
                if len(hits) >= MAX_HITS or seen >= MAX_ENTRIES:
                    break
                try:
                    if e.is_symlink():
                        continue
                    st = e.stat(follow_symlinks=False)
                    if e.is_dir(follow_symlinks=False):
                        if e.name in VCS_DIRS:
                            hits.append(_hit(e.path, "repository", st))
                        elif e.name not in SKIP_DIRS and depth < MAX_DEPTH:
                            stack.append((e.path, depth + 1))
                    elif stat.S_ISREG(st.st_mode):
                        kind = classify(e.name)
                        if kind:
                            hits.append(_hit(e.path, kind, st))
                except OSError:
                    continue
    return hits


def _hit(path: str, kind: str, st: os.stat_result) -> dict:
    return {"path": path, "kind": kind, "size": st.st_size, "mode": oct(st.st_mode & 0o7777),
            "world_readable": bool(st.st_mode & 0o004), "modified": int(st.st_mtime)}
