
from __future__ import annotations

WEB_TOOLS: dict[str, str] = {
    "run_curl": "enabled",
    "run_httpx": "enabled",
    "run_whatweb": "enabled",
    "run_nikto": "enabled",
    "run_ffuf": "enabled",
    "run_nuclei": "enabled",
    "run_sqlmap": "enabled",
    "run_dalfox": "enabled",
    "run_cors_scan": "enabled",
    "run_jwt_scan": "enabled",
}

__all__ = ["WEB_TOOLS"]
