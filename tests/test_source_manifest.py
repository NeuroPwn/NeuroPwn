"""Source-binding checks use tiny source fixtures, never native model reloads."""

import builtins
import hashlib
import json
import sys
import types
from pathlib import Path

import pytest

if sys.platform != "win32":
    try:
        import msvcrt  # noqa: F401
    except ImportError:
        # host_bootstrap.py imports Windows-only msvcrt (file locking) at module
        # level. Shim the two symbols it uses so the source-binding checks run
        # unchanged on non-Windows CI hosts.
        _msvcrt_stub = types.ModuleType("msvcrt")
        _msvcrt_stub.LK_NBLCK = 2
        _msvcrt_stub.LK_UNLCK = 0
        _msvcrt_stub.locking = lambda *args, **kwargs: None
        sys.modules["msvcrt"] = _msvcrt_stub

import host_bootstrap as host

ROOT = Path(__file__).resolve().parents[1]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def source_set(tmp_path):
    root = tmp_path / "source"
    files = (
        "host_bootstrap.py",
        "memory/__init__.py",
        "memory/schema.sql",
        "intelligence/api.py",
    )
    for rel in files:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# controlled source fixture\n", encoding="utf-8")
    value = {
        "format": 1,
        "purpose": "Controlled test fixture only",
        "source_set": "unit-fixture",
        "base_commit": "a" * 40,
        "overlay_source_sha256": {
            rel: digest((root / rel).read_bytes()) for rel in files
        },
    }
    sidecar = tmp_path / "SOURCE_BINDING_MANIFEST.json"
    return root, sidecar, value


def provision(sidecar, value):
    raw = json.dumps(value).encode()
    sidecar.write_bytes(raw)
    return digest(raw)


def test_valid_provisioned_manifest(source_set):
    root, sidecar, value = source_set
    proof = host.verify_source_manifest(root, sidecar, provision(sidecar, value))
    assert proof["covered_files"] == 4 and proof["source_set"] == "unit-fixture"


def test_missing_manifest(source_set):
    root, sidecar, _ = source_set
    with pytest.raises(host.SourceManifestError, match="missing or unreadable"):
        host.verify_source_manifest(root, sidecar, "a" * 64)


@pytest.mark.parametrize(
    "raw", [b"{", b"[]", b"null", b"{}", b'{"format":1,"format":1}', b"\xff"]
)
def test_invalid_manifest(source_set, raw):
    root, sidecar, _ = source_set
    sidecar.write_bytes(raw)
    with pytest.raises(host.SourceManifestError):
        host.verify_source_manifest(root, sidecar, digest(raw))


@pytest.mark.parametrize("pin", [None, "", "not-a-sha256", "f" * 64])
def test_missing_invalid_or_mismatching_pin(source_set, pin):
    root, sidecar, value = source_set
    provision(sidecar, value)
    with pytest.raises(host.SourceManifestError):
        host.verify_source_manifest(root, sidecar, pin)


@pytest.mark.parametrize(
    "change", ["omitted", "extra", "bad_hash", "traversal", "absolute", "backslash"]
)
def test_invalid_coverage_or_path(source_set, change):
    root, sidecar, value = source_set
    sources = value["overlay_source_sha256"]
    if change == "omitted":
        del sources["memory/__init__.py"]
    elif change == "extra":
        sources["extra.py"] = "a" * 64
    elif change == "bad_hash":
        sources["host_bootstrap.py"] = True
    else:
        sources[
            {
                "traversal": "../escape.py",
                "absolute": "/escape.py",
                "backslash": "memory\\escape.py",
            }[change]
        ] = "a" * 64
    with pytest.raises(host.SourceManifestError):
        host.verify_source_manifest(root, sidecar, provision(sidecar, value))


def test_changed_source_rejected(source_set):
    root, sidecar, value = source_set
    pin = provision(sidecar, value)
    (root / "intelligence/api.py").write_text("# changed source\n")
    with pytest.raises(host.SourceManifestError, match="source SHA256 mismatch"):
        host.verify_source_manifest(root, sidecar, pin)


@pytest.mark.parametrize("condition", ["missing", "invalid", "wrong_pin"])
def test_main_rejects_before_native_import_or_state_creation(
    tmp_path, monkeypatch, condition
):
    sidecar = tmp_path / "SOURCE_BINDING_MANIFEST.json"
    raw = b"{" if condition == "invalid" else b"{}"
    if condition != "missing":
        sidecar.write_bytes(raw)
    binding = tmp_path / "binding.json"
    binding.write_text(
        json.dumps(
            {
                "delivery_root": str(tmp_path),
                "state_directory": str(tmp_path / "state"),
                "expected_source_manifest_sha256": "f" * 64
                if condition == "wrong_pin"
                else digest(raw),
            }
        )
    )
    monkeypatch.setattr(host.sys, "argv", ["host_bootstrap", "--binding", str(binding)])
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        assert name not in {"uvicorn", "memory.rag.remote_api"}, (
            "Native/HTTP initialization occurred"
        )
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    with pytest.raises(host.SourceManifestError):
        host.main()
    assert not (tmp_path / "state").exists()


def test_shipped_manifest_covers_actual_checkout(tmp_path):
    shipped = ROOT / "config/reviewed_source_manifest.json"
    raw = shipped.read_bytes()
    sidecar = tmp_path / "SOURCE_BINDING_MANIFEST.json"
    sidecar.write_bytes(raw)
    proof = host.verify_source_manifest(ROOT, sidecar, digest(raw))
    expected = {"host_bootstrap.py", "memory/schema.sql"}
    expected.update(
        p.relative_to(ROOT).as_posix()
        for folder in ("memory", "intelligence")
        for p in (ROOT / folder).rglob("*.py")
    )
    assert proof["covered_files"] == len(expected)
    assert set(json.loads(raw)["overlay_source_sha256"]) == expected
