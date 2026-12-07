"""Pytest configuration and live-test marker gating."""

from __future__ import annotations

import os

import pytest

LIVE_ONLY_MARKERS = ("docker", "burp", "live")


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Skip docker, burp, and live tests unless NEUROPWN_LIVE_TESTS=1."""
    if os.getenv("NEUROPWN_LIVE_TESTS") == "1":
        return

    skip_live = pytest.mark.skip(
        reason="Requires local lab/Docker/Burp environment; set NEUROPWN_LIVE_TESTS=1 to run."
    )
    for item in items:
        if any(marker in item.keywords for marker in LIVE_ONLY_MARKERS):
            item.add_marker(skip_live)
