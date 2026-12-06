"""Synthetic foreign-schema safety regressions; never use RAG/foreign real assets."""

import hashlib
import importlib
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest

ROOT = Path(
    os.environ.get(
        "NEUROPWN_REGRESSION_SOURCE_ROOT", Path(__file__).resolve().parents[1]
    )
)
sys.path.insert(0, str(ROOT))
_memory = importlib.import_module("memory.db_manager")
APPLICATION_ID = _memory.APPLICATION_ID
SCHEMA_VERSION = _memory.SCHEMA_VERSION
DatabaseManager = _memory.DatabaseManager
MemoryValidationError = _memory.MemoryValidationError


def snapshot(path, view=None):
    with closing(
        sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    ) as conn:
        result = {
            "application_id": conn.execute("PRAGMA application_id").fetchone()[0],
            "user_version": conn.execute("PRAGMA user_version").fetchone()[0],
            "schema": conn.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"
            ).fetchall(),
            "view_result": conn.execute('SELECT * FROM "' + view + '"').fetchall()
            if view
            else None,
        }
    result["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    result["bytes"] = path.read_bytes()
    return result


@pytest.mark.parametrize(
    "kind,name",
    [
        ("VIEW", "foreign_report"),
        ("TABLE", "foreign_records"),
        ("VIEW", "sqliteXreport"),
        ("TABLE", "sqliteXforeign"),
        ("VIEW", "SQLITExreport"),
        ("TABLE", "sqlite%foreign"),
    ],
)
def test_nonempty_foreign_schema_is_unchanged(tmp_path, kind, name):
    path = tmp_path / "synthetic_foreign.sqlite"
    with closing(sqlite3.connect(path)) as conn:
        sql = (
            'CREATE VIEW "' + name + '" AS SELECT 7 AS value'
            if kind == "VIEW"
            else 'CREATE TABLE "' + name + '"(value INTEGER)'
        )
        conn.execute(sql)
        if kind == "TABLE":
            conn.execute('INSERT INTO "' + name + '" VALUES (7)')
        conn.commit()
    before = snapshot(path, name if kind == "VIEW" else None)
    assert before["application_id"] == before["user_version"] == 0
    with pytest.raises(MemoryValidationError, match="unsupported_memory_database"):
        DatabaseManager(path).initialize()
    assert snapshot(path, name if kind == "VIEW" else None) == before
    if kind == "TABLE":
        with closing(sqlite3.connect(path)) as conn:
            assert conn.execute('SELECT value FROM "' + name + '"').fetchall() == [(7,)]


def test_new_and_supported_existing_memory_are_idempotent(tmp_path):
    path = tmp_path / "synthetic_findings.sqlite"
    db = DatabaseManager(path)
    db.initialize()
    db.record_execution(
        "synthetic.example", "controlled", {}, "Synthetic only", execution_id="stable"
    )
    before = snapshot(path)
    DatabaseManager(path).initialize()
    assert snapshot(path) == before
    assert (
        before["application_id"] == APPLICATION_ID
        and before["user_version"] == SCHEMA_VERSION
    )
    assert db.query_findings_db("synthetic.example")["already_executed"]


def test_reserved_internal_objects_do_not_make_empty_user_schema_foreign(tmp_path):
    path = tmp_path / "synthetic_empty.sqlite"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE transient(id INTEGER PRIMARY KEY AUTOINCREMENT)")
        conn.execute("DROP TABLE transient")
        assert conn.execute("SELECT name FROM sqlite_master").fetchall() == [
            ("sqlite_sequence",)
        ]
        conn.commit()
    DatabaseManager(path).initialize()
    assert snapshot(path)["application_id"] == APPLICATION_ID
