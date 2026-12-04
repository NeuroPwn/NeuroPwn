# NeuroPwn Always-Rejected Findings List

Any candidate finding matching a rule below MUST be marked `REFUTED` (`final_severity: "suppressed"`) unless chained with a separately verified, high-impact exploit demonstrating concrete compromise.

1. **Missing HTTP Security Headers Alone:** Missing `CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, or `Referrer-Policy` without a proven exploit (e.g., confirmed XSS or sensitive clickjacking).
2. **Software Version / Banner Disclosure Alone:** `Server` or `X-Powered-By` headers revealing a version string without a verified, reproducible vulnerability or confirmed affected CVE from `cve_rag_agent`.
3. **Unverified Version-Only CVE Matches:** Broad product-level CVEs (`version_match: null` or `unverified`) with no behavioral confirmation or PoC replay.
4. **Self-XSS & Non-Exploitable Reflection:** XSS requiring the victim to paste payloads into their own console/session, or reflected input inside non-executable `application/json` responses with `nosniff`.
5. **Public Static CORS Wildcards:** `Access-Control-Allow-Origin: *` on unauthenticated public assets where `Access-Control-Allow-Credentials` is not `true` and no private data is returned.
6. **Clickjacking on Non-Sensitive Pages:** Framing of login/marketing/public pages with no authenticated state-changing action.
7. **Missing Rate Limiting / Brute-Force Theory:** Theoretical brute-force or DoS findings (rate-limit exhaustion and DoS testing are prohibited under `no_dos: true`).
8. **Cookie Flag Best-Practice Noise:** Missing `Secure` or `HttpOnly` on non-session tracking/preference cookies (e.g., language or theme cookies).
9. **Generic OPTIONS / TRACE or Soft-404 Scanner Hits:** Automated scanner matches triggered by custom 200 OK error pages without verifying actual content or execution.
10. **Theoretical / Best-Practice Advice:** Findings lacking a concrete endpoint, `poc_request`, and verifiable `evidence_excerpt`.