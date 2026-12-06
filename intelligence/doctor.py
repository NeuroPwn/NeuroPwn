from __future__ import annotations

import ctypes
import importlib.metadata
import importlib.util
import os
import platform
import shutil
import sqlite3
import sys
from pathlib import Path
from typing import Any

from .common import utcnow

def physical_memory() -> int | None:
    if os.name != "nt":
        try:
            return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        except (ValueError, OSError):
            return None
    class Memory(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(x, ctypes.c_ulonglong) for x in ("total", "available", "page_total", "page_available", "virtual_total", "virtual_available", "extended")]
    state = Memory()
    state.length = ctypes.sizeof(state)
    return int(state.total) if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)) else None

def doctor(root: Path) -> dict[str, Any]:
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE VIRTUAL TABLE t USING fts5(text)")
    packages = {}
    for name in ("numpy", "PyYAML", "defusedxml", "pytest", "torch", "transformers", "faiss-cpu", "ijson"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {"at": utcnow(), "python": sys.version, "platform": platform.platform(), "cpu_count": os.cpu_count(), "ram_bytes": physical_memory(), "disk": shutil.disk_usage(root)._asdict(), "sqlite": sqlite3.sqlite_version, "fts5": True, "packages": packages, "query_network_required": False}
