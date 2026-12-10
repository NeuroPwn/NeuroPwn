#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

TIMEOUT_S = 10
MAX_BODY = 0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow redirects; the 3xx response is surfaced to the caller."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _lower_hdrs(raw) -> dict[str, str]:
    return {k.lower(): v for k, v in raw.items()} if raw else {}


def _result(method: str, origin: str, status: int, hdrs: dict[str, str]) -> dict:
    out: dict = {
        "method": method,
        "origin": origin,
        "status": status,
        "acao": hdrs.get("access-control-allow-origin"),
        "acac": hdrs.get("access-control-allow-credentials"),
        "acah": hdrs.get("access-control-allow-headers"),
        "acam": hdrs.get("access-control-allow-methods"),
    }
    if 300 <= status < 400:
        out["redirect_location"] = hdrs.get("location")
        out["redirect_blocked"] = True
    return out


def _probe(url: str, method: str, origin: str, extra_headers: dict[str, str]) -> dict:
    headers = {"User-Agent": "neuropwn-cors-scan/1.0.0", "Origin": origin}
    headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers, method=method)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    try:
        with opener.open(req, timeout=TIMEOUT_S) as resp:
            return _result(method, origin, resp.status, _lower_hdrs(resp.headers))
    except urllib.error.HTTPError as exc:
        return _result(method, origin, exc.code, _lower_hdrs(exc.headers))
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, ValueError) as exc:
        return {"method": method, "origin": origin, "error": str(exc)[:200]}


def _classify(probe: dict, origin: str) -> dict:
    acao = probe.get("acao")
    acac = (probe.get("acac") or "").lower() == "true"
    reflected = acao == origin
    wildcard = acao == "*"
    probe["reflected"] = reflected
    probe["wildcard"] = wildcard
    probe["credentialed_reflection"] = reflected and acac
    return probe


def main() -> int:
    ap = argparse.ArgumentParser(prog="cors_scan")
    ap.add_argument("--origin", default="https://evil.example")
    ap.add_argument("--credentialed", action="store_true")
    ap.add_argument("url")
    args = ap.parse_args()

    checks = []
    checks.append(_classify(_probe(args.url, "GET", args.origin, {}), args.origin))
    checks.append(_classify(_probe(args.url, "GET", "null", {}), "null"))
    checks.append(_classify(_probe(args.url, "GET", "https://evil.example", {}), "https://evil.example"))
    if args.credentialed:
        checks.append(_classify(_probe(args.url, "OPTIONS", args.origin, {}), args.origin))

    summary = {
        "reflection": any(c.get("reflected") for c in checks),
        "wildcard": any(c.get("wildcard") for c in checks),
        "null_origin": any(c.get("reflected") and c.get("origin") == "null" for c in checks),
        "credentialed": any(c.get("credentialed_reflection") for c in checks),
    }
    json.dump({"url": args.url, "checks": checks, "summary": summary}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
