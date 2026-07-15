from __future__ import annotations

from pathlib import Path
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.main import create_app
from app.tls_probe import TlsProbeResult


def make_client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(tmp_path / "test.db"))


def test_health_reports_offline_mode(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["analysis_mode"] == "offline-passive"


def test_analysis_redacts_private_url_data_and_detects_lookalike(tmp_path: Path) -> None:
    payload = {
        "url": "http://user:secret@paypa1-secure-login.top/session?token=private#account",
        "signals": {
            "domain_age_days": 4,
            "page": {
                "login_form_count": 1,
                "password_field_count": 1,
                "form_actions": ["https://collector.example/submit"],
                "suspicious_javascript": ["obfuscated eval payload"],
            },
        },
    }
    with make_client(tmp_path) as client:
        response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["score"] >= 75
    assert result["risk_level"] == "critical"
    assert "private" not in response.text
    assert "secret" not in response.text
    assert result["target"]["normalized_url"] == "http://paypa1-secure-login.top/session"
    assert result["target"]["query_redacted"] is True
    codes = {finding["code"] for finding in result["findings"]}
    assert "domain.brand_lookalike" in codes
    assert "page.external_form_action" in codes


def test_analysis_does_not_persist_implicitly(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        analysis = client.post("/api/v1/analyze/domain", json={"domain": "example.com"})
        reports = client.get("/api/v1/reports")
    assert analysis.status_code == 200
    assert reports.json()["total"] == 0


def test_create_list_get_and_export_report(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        analysis = client.post(
            "/api/v1/analyze",
            json={"url": "https://example.com/login?email=private@example.com"},
        ).json()
        created_response = client.post(
            "/api/v1/reports",
            json={"analysis": analysis, "title": "Example investigation", "notes": "Reviewed locally", "tags": ["Triage"]},
        )
        assert created_response.status_code == 201
        created = created_response.json()

        listing = client.get("/api/v1/reports?limit=10&offset=0")
        assert listing.status_code == 200
        assert listing.json()["total"] == 1
        assert listing.json()["items"][0]["tags"] == ["triage"]

        detail = client.get(f"/api/v1/reports/{created['id']}")
        assert detail.status_code == 200
        assert detail.json()["notes"] == "Reviewed locally"
        assert "private@example.com" not in detail.text

        exported = client.get(f"/api/v1/reports/{created['id']}/export")
        assert exported.status_code == 200
        assert exported.headers["content-disposition"].startswith("attachment;")


def test_rejects_non_http_and_malformed_domain_targets(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        file_url = client.post("/api/v1/analyze", json={"url": "file:///etc/passwd"})
        domain_with_path = client.post("/api/v1/analyze/domain", json={"domain": "example.com/login"})
    assert file_url.status_code == 422
    assert domain_with_path.status_code == 422


def test_report_not_found(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        response = client.get("/api/v1/reports/aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa")
    assert response.status_code == 404


def test_tls_endpoint_rejects_local_targets_without_connecting(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        response = client.post("/api/v1/network/tls", json={"hostname": "localhost"})
    assert response.status_code == 422


def test_tls_endpoint_returns_structured_certificate_metadata(tmp_path: Path, monkeypatch) -> None:
    import app.main as main_module

    result = TlsProbeResult(
        hostname="example.com",
        resolved_ip="93.184.216.34",
        port=443,
        valid=True,
        hostname_matches=True,
        is_self_signed=False,
        issuer="commonName=Example CA",
        subject="commonName=example.com",
        valid_from=datetime(2025, 1, 1, tzinfo=timezone.utc),
        valid_to=datetime(2030, 1, 1, tzinfo=timezone.utc),
        protocol="TLSv1.3",
        fingerprint_sha256="a" * 64,
    )
    monkeypatch.setattr(main_module, "probe_tls", lambda *_args, **_kwargs: result)
    with make_client(tmp_path) as client:
        response = client.post("/api/v1/network/tls", json={"hostname": "example.com", "port": 443})
    assert response.status_code == 200
    assert response.json()["fingerprint_sha256"] == "a" * 64
    assert response.json()["source"] == "PhishLens opt-in local TLS probe"
