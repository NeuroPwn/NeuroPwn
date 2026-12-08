#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import time

WORDLIST = (
    "secret", "password", "123456", "admin", "jwt", "token", "key", "pass",
    "test", "changeme", "1234", "12345", "12345678", "qwerty", "letmein",
    "welcome", "login", "master", "default", "neuropwn", "api", "dev",
    "supersecret", "root", "toor", "abc123", "iloveyou", "sunshine",
    "princess", "football", "monkey", "dragon", "baseball", "trustno1",
    "hunter2", "p@ssw0rd", "passw0rd", "access", "hello", "freedom",
)
MAX_TOKEN_CHARS = 4096
ALL_CHECKS = ("alg_none", "claims", "weak_secret", "kid_jku_anomalies")


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _check_alg_none(header: dict, signature: str) -> dict:
    alg = str(header.get("alg", ""))
    if alg.lower() == "none" or signature == "":
        return {"name": "alg_none", "verdict": "FAIL", "detail": f"alg={alg!r} with empty/none signature"}
    return {"name": "alg_none", "verdict": "PASS", "detail": f"alg={alg!r}"}


def _check_claims(claims: dict) -> dict:
    now = int(time.time())
    problems = []
    exp = claims.get("exp")
    if isinstance(exp, int) and exp < now:
        problems.append("exp in the past")
    nbf = claims.get("nbf")
    if isinstance(nbf, int) and nbf > now + 300:
        problems.append("nbf in the future")
    iat = claims.get("iat")
    if isinstance(iat, int) and iat > now + 300:
        problems.append("iat in the future")
    risky = [c for c in claims if c.lower() in ("admin", "is_admin", "role", "sudo", "root")]
    if risky:
        problems.append("privileged claim names: " + ",".join(sorted(risky)))
    if problems:
        return {"name": "claims", "verdict": "WARN", "detail": "; ".join(problems)[:200]}
    return {"name": "claims", "verdict": "PASS", "detail": "no claim anomalies"}


def _check_weak_secret(header: dict, signing_input: str, signature: str) -> dict:
    alg = str(header.get("alg", "")).upper()
    if alg not in ("HS256", "HS384", "HS512"):
        return {"name": "weak_secret", "verdict": "PASS", "detail": f"alg={alg} not HMAC; skip"}
    try:
        sig_bytes = _b64url_decode(signature)
    except (ValueError, UnicodeEncodeError):
        return {"name": "weak_secret", "verdict": "PASS", "detail": "signature not decodable"}
    hashes = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    digestmod = hashes[alg]
    for word in WORDLIST:
        mac = hmac.new(word.encode("utf-8"), signing_input.encode("ascii"), digestmod).digest()
        if hmac.compare_digest(mac, sig_bytes):
            return {"name": "weak_secret", "verdict": "FAIL", "detail": f"weak signing secret matched: {word}"}
    return {"name": "weak_secret", "verdict": "PASS", "detail": "no match in baked wordlist"}


def _check_kid_jku(header: dict) -> dict:
    problems = []
    kid = header.get("kid")
    if isinstance(kid, str):
        lowered = kid.lower()
        if any(tok in lowered for tok in ("../", "..\\", "/etc/", "c:\\", "/proc/", "file:")):
            problems.append("kid path traversal pattern")
        if kid.startswith("/"):
            problems.append("kid is absolute path")
    for field in ("jku", "x5u"):
        value = header.get(field)
        if isinstance(value, str) and value:
            problems.append(f"{field} present ({value[:80]})")
    if problems:
        return {"name": "kid_jku_anomalies", "verdict": "FAIL", "detail": "; ".join(problems)[:200]}
    return {"name": "kid_jku_anomalies", "verdict": "PASS", "detail": "no kid/jku anomalies"}


def main() -> int:
    ap = argparse.ArgumentParser(prog="jwt_scan")
    ap.add_argument("--checks", default=",".join(ALL_CHECKS))
    ap.add_argument("token")
    args = ap.parse_args()

    if len(args.token) > MAX_TOKEN_CHARS:
        print(json.dumps({"error": "token too long"}))
        return 2
    parts = args.token.split(".")
    if len(parts) != 3:
        print(json.dumps({"error": "token must have 3 dot-separated parts"}))
        return 2
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeEncodeError, json.JSONDecodeError):
        print(json.dumps({"error": "token header/claims not valid base64url JSON"}))
        return 2
    if not isinstance(header, dict) or not isinstance(claims, dict):
        print(json.dumps({"error": "header and claims must be JSON objects"}))
        return 2

    requested = [c.strip() for c in args.checks.split(",") if c.strip()]
    unknown = [c for c in requested if c not in ALL_CHECKS]
    if unknown:
        print(json.dumps({"error": "unknown checks: " + ",".join(unknown)}))
        return 2

    signing_input = parts[0] + "." + parts[1]
    runners = {
        "alg_none": lambda: _check_alg_none(header, parts[2]),
        "claims": lambda: _check_claims(claims),
        "weak_secret": lambda: _check_weak_secret(header, signing_input, parts[2]),
        "kid_jku_anomalies": lambda: _check_kid_jku(header),
    }
    results = [runners[name]() for name in requested]
    out = {
        "header": {k: v for k, v in header.items() if isinstance(v, (str, int, float, bool))},
        "claim_names": sorted(str(k) for k in claims)[:50],
        "checks": results,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
