from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..common import ROOT

def load_fixture(path: Path = ROOT / "tests/fixtures/corpus.json") -> dict[str, Any]:
    if path.stat().st_size > 1048576:
        raise ValueError("Fixture size limit")
    value = json.loads(path.read_text(encoding="utf-8"))
    if value["kind"] != "synthetic-fixture" or len(value["documents"]) > 100 or len(value["records"]) > 100:
        raise ValueError("Invalid or oversized fixture")
    if any(len(doc["text"].encode()) > 1048576 for doc in value["documents"]):
        raise ValueError("Document limit")
    return value
