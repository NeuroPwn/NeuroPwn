"""Tests for the NeuroPwn local web UI API and security guards."""

from __future__ import annotations

from fastapi.testclient import TestClient

from ui.server import app

client = TestClient(app)
UI_HDR = {"X-NeuroPwn-UI": "1"}


def test_ui_index_and_static_assets() -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert "NEURO" in r.text
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200


def test_ui_status_tools_findings_reports() -> None:
    st = client.get("/api/status")
    assert st.status_code == 200
    data = st.json()
    assert "docker" in data and "ollama" in data and "scope" in data

    tools = client.get("/api/tools")
    assert tools.status_code == 200
    assert len(tools.json()["tools"]) == 15

    assert client.get("/api/approvals").status_code == 200
    assert client.get("/api/findings").status_code == 200
    assert client.get("/api/reports").status_code == 200
    assert client.get("/api/runs/current").status_code == 200
    assert client.get("/api/runs/history").status_code == 200


def test_ui_csrf_and_origin_enforcement() -> None:
    # Missing X-NeuroPwn-UI header must be rejected on mutating endpoints
    r_no_hdr = client.post("/api/runs/stop", json={})
    assert r_no_hdr.status_code == 403

    # Cross-origin Origin header must be rejected
    r_bad_origin = client.post(
        "/api/runs/stop",
        json={},
        headers={**UI_HDR, "Origin": "https://evil.example"},
    )
    assert r_bad_origin.status_code == 403

    # Loopback Origin + custom header succeeds
    r_ok = client.post(
        "/api/runs/stop",
        json={},
        headers={**UI_HDR, "Origin": "http://127.0.0.1:8787"},
    )
    assert r_ok.status_code == 200


def test_ui_report_path_traversal_blocked() -> None:
    for bad in ("../config/scope.json", "..\\..\\secret.md", "/etc/passwd", "foo.txt"):
        r = client.get("/api/reports/file", params={"path": bad})
        assert r.status_code in (400, 403)


def test_ui_scope_validation_rejects_invalid_payload() -> None:
    r = client.put("/api/scope", json={"scope": {"bogus": True}}, headers=UI_HDR)
    assert r.status_code == 400


def test_ui_mock_run_rejects_out_of_scope_target() -> None:
    r = client.post(
        "/api/runs/start",
        json={"target": "https://example.com", "llm_mode": "mock", "rag_mode": "disabled"},
        headers=UI_HDR,
    )
    assert r.status_code == 400
    assert "Scope check failed" in r.json()["detail"]
