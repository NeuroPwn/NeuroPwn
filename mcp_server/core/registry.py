"""Immutable tool registry holding validated LoadedTool entries and issues."""

from __future__ import annotations

from collections.abc import Iterable
from types import MappingProxyType

from mcp_server.core.manifest_loader import LoadedTool, ManifestIssue


class Registry:
    """Immutable name -> LoadedTool registry constructed at server startup."""

    __slots__ = ("_tools", "_ordered", "_issues")

    def __init__(
        self,
        loaded_tools: Iterable[LoadedTool],
        issues: Iterable[ManifestIssue] = (),
    ) -> None:
        ordered = tuple(loaded_tools)
        mapping: dict[str, LoadedTool] = {}
        for item in ordered:
            name = item.manifest.name
            if name in mapping:
                raise ValueError(f"Duplicate tool name passed to Registry: {name!r}")
            mapping[name] = item
        object.__setattr__(self, "_ordered", ordered)
        object.__setattr__(self, "_tools", MappingProxyType(mapping))
        object.__setattr__(self, "_issues", tuple(issues))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Registry is immutable after construction.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("Registry is immutable after construction.")

    def get(self, name: str) -> LoadedTool | None:
        """Return LoadedTool by name, or None if unknown."""
        return self._tools.get(name)

    def all(self) -> list[LoadedTool]:
        """Return all valid loaded tools in manifest order."""
        return list(self._ordered)

    def enabled(self) -> list[LoadedTool]:
        """Return all valid tools where manifest.enabled is True."""
        return [item for item in self._ordered if item.manifest.enabled]

    @property
    def issues(self) -> tuple[ManifestIssue, ...]:
        """Immutable tuple of validation issues encountered while loading."""
        return self._issues
