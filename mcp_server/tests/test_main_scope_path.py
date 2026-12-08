"""resolve_scope_path strict-priority tests (env > config_dir/scope.json > repo-root fallback)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import mcp_server.main as main_module
from mcp_server.core.models import ScopeConfigError, load_scope_file
from mcp_server.main import resolve_scope_path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
LEGACY_SCOPE = FIXTURES / "scope_legacy.json"


def _write_valid_scope(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(LEGACY_SCOPE, path)


def _patch_repo_root(monkeypatch: pytest.MonkeyPatch, repo_root: Path) -> None:
    monkeypatch.setattr(main_module, "REPO_ROOT", repo_root)


def test_env_override_absolute_wins_over_candidates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    _write_valid_scope(config_dir / "scope.json")
    _write_valid_scope(repo_root / "config" / "scope.json")
    override = tmp_path / "elsewhere" / "custom-scope.json"
    _write_valid_scope(override)

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(override))

    resolved = resolve_scope_path(config_dir)
    assert resolved == override
    assert load_scope_file(resolved).scope is not None


def test_env_override_relative_resolves_against_repo_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    _write_valid_scope(config_dir / "scope.json")
    override = repo_root / "team" / "scope.json"
    _write_valid_scope(override)

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", "team/scope.json")

    assert resolve_scope_path(config_dir) == override


def test_env_override_missing_fails_closed_without_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A set-but-missing override must fail closed: no fallthrough to other candidates."""
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    _write_valid_scope(config_dir / "scope.json")
    _write_valid_scope(repo_root / "config" / "scope.json")
    missing = tmp_path / "nope" / "missing-scope.json"

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(missing))

    resolved = resolve_scope_path(config_dir)
    assert resolved == missing
    with pytest.raises(ScopeConfigError):
        load_scope_file(resolved)


def test_env_override_invalid_content_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    _write_valid_scope(config_dir / "scope.json")
    bad = tmp_path / "bad-scope.json"
    bad.write_text("{ not json", encoding="utf-8")

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(bad))

    with pytest.raises(ScopeConfigError):
        load_scope_file(resolve_scope_path(config_dir))


def test_config_dir_scope_preferred_over_repo_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    _write_valid_scope(config_dir / "scope.json")
    _write_valid_scope(repo_root / "config" / "scope.json")

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)

    assert resolve_scope_path(config_dir) == config_dir / "scope.json"


def test_repo_root_config_scope_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    config_dir.mkdir(parents=True, exist_ok=True)
    _write_valid_scope(repo_root / "config" / "scope.json")

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)

    resolved = resolve_scope_path(config_dir)
    assert resolved == repo_root / "config" / "scope.json"
    assert load_scope_file(resolved).scope is not None


def test_no_candidates_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "mcp_server" / "config"
    repo_root = tmp_path
    config_dir.mkdir(parents=True, exist_ok=True)

    _patch_repo_root(monkeypatch, repo_root)
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)

    resolved = resolve_scope_path(config_dir)
    assert resolved == config_dir / "scope.json"
    with pytest.raises(ScopeConfigError):
        load_scope_file(resolved)


def test_shipped_real_config_layout_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    """Against the real repo layout: mcp_server/config has no scope.json, so the
    repo-root config/scope.json fallback must be selected (and be loadable)."""
    repo_root = Path(__file__).resolve().parents[2]
    config_dir = repo_root / "mcp_server" / "config"
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)
    resolved = resolve_scope_path(config_dir)
    assert resolved.name == "scope.json"
    assert resolved.is_file()
    assert resolved == repo_root / "config" / "scope.json" or resolved == config_dir / "scope.json"
    assert load_scope_file(resolved).scope is not None
