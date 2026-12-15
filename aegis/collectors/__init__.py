"""Collectors observe the system. They only read; they never change anything."""

from __future__ import annotations

import platform


def collect(cfg) -> dict:
    system = platform.system()
    if system == "Linux":
        from . import linux
        return linux.collect(cfg)
    # shortcut: only Linux is implemented; Windows/macOS collectors plug in here with the same snapshot shape.
    raise NotImplementedError(f"This version of A.E.G.I.S. monitors Linux only (this host: {system}).")
