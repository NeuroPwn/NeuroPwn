# Phase 0 findings

- Date: 2026-12-04
- OS: Windows (edition/build not collected); RAM: not collected

## 1. Environment

| Item | Result |
|---|---|
| Python | User reported Python 3.14.5 in project venv; execution from this sandbox is denied. |
| Docker | User reported Docker Engine 29.10.1, `desktop-linux`. Docker CLI here cannot access Docker named pipe (`permission denied`). |
| `docker run hello-world` | Not run here. |
| WSL2 / memory | Docker reports WSL2 and 15.52 GiB available; configured memory limit not checked. |
| Node / Inspector | Not collected / not run. |
| Lab | Juice Shop at `http://127.0.0.1:3000` appears in prior project notes; not verified running. Start command unknown. |

## 2. Burp Suite

### 2.1 Versions
- Burp Suite Community Edition 2026.3.3 (window title).
- PortSwigger BApp `MCP Server` installed; source shown as `github.com/portswigger/mcp-server`.
- Extension version not displayed. BApp Store row “last updated 2026-11-06” is not a version.

### 2.2 Settings observed

| Setting | Value |
|---|---|
| Project | Temporary Project |
| Enabled | On |
| Listener | `127.0.0.1:9876` |
| Config-editing tools | Off |
| Require approval for HTTP requests / project-data access | Both On |
| Always allow HTTP history / WebSocket / Organizer | All Off |
| Filter config credentials | On |

### 2.3 Transport

`GET http://127.0.0.1:9876/` returned an SSE `endpoint` event with a session ID. The Python MCP 2.3.0 SSE client initialized and listed tools; server protocol reported `2025-06-18`. A bare GET `/mcp` returned 400 “No valid session ID provided”; this is not a Streamable HTTP protocol test. Proposed bridge: SSE at `http://127.0.0.1:9876/`. Streamable HTTP remains unverified.

### 2.4 Live tool list and approved schemas

The live server listed 24 names (the complete raw tools/list transcript is not retained in this repo): `send_http1_request`, `send_http2_request`, `create_repeater_tab`, `create_repeater_tab_http2`, `send_to_intruder`, `url_encode`, `url_decode`, `base64_encode`, `base64_decode`, `generate_random_string`, `output_project_options`, `output_user_options`, `set_project_options`, `set_user_options`, `get_proxy_http_history`, `get_proxy_http_history_regex`, `get_organizer_items`, `get_organizer_items_regex`, `get_proxy_websocket_history`, `get_proxy_websocket_history_regex`, `set_task_execution_engine_state`, `set_proxy_intercept_state`, `get_active_editor_contents`, `set_active_editor_contents`.

Only two operations may be exposed:

```json
[
 {"name":"send_http1_request","description":"Issues an HTTP/1.1 request and returns the response.","inputSchema":{"type":"object","properties":{"content":{"type":"string"},"targetHostname":{"type":"string"},"targetPort":{"type":"integer"},"usesHttps":{"type":"boolean"}},"required":["content","targetHostname","targetPort","usesHttps"]}},
 {"name":"get_proxy_http_history","description":"Displays items within the proxy HTTP history","inputSchema":{"type":"object","properties":{"count":{"type":"integer"},"offset":{"type":"integer"}},"required":["count","offset"]}}
]
```

All other downstream tools stay inaccessible. History access is read-only but Burp displayed a project-data approval prompt; user authorized it and **Allow Once** was selected. No permanent allow setting was enabled.

### 2.5 Behavior

A filtered history query for the Juice Shop host returned “Reached end of items”; there was no matching lab item. History shape, pagination defaults, headers/body, and a redacted sample are unknown. `send_http1_request` takes raw HTTP text plus hostname, port, and HTTPS flag. No request was sent to the lab, so response shape, redirect behavior, approval result, Deny, and unanswered-timeout behavior are unverified. Burp output reports requests without Origin header are blocked.

## 3. Team answers

No actual teammate answers were found in the project chat. The chat confirms D13: 15 External tools are `run_dig`, `run_whois`, `run_subfinder`, `run_httpx`, `run_whatweb`, `run_nmap`, `run_nuclei`, `run_nmap_vuln`, `run_nikto`, `run_ffuf`, `run_curl`, `run_sqlmap`, `run_dalfox`, `run_cors_scan`, and `run_jwt_scan`; Internal tools do not register here. Still unknown: orchestrator transport; owner of per-agent filtering; internal tool invocation; evidence format/path; first tools/image-pinning policy; final agent list. No individual answers invented.

## 4. Blockers

No local Juice Shop history/send sample; extension version not displayed; Deny/timeout not observed; six teammate answers are missing. User said delivery is Sunday morning; exact hour, Node version, and Inspector status are unknown. Docker named pipe is inaccessible in this sandbox. Apply the 2-day cut line: keep Burp disabled until local-lab evidence and team answers are recorded.

## 5. Safety checklist

- [x] Temporary Burp project.
- [ ] Browsed only the lab (no browsing performed for this test).
- [x] No secrets or real browsing data included.
- [x] Config-editing tools off.
- [x] Burp listener on loopback.


