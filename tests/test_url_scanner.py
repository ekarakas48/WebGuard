import pytest
import httpx

from app.services.security_scanner import scan_url


@pytest.mark.anyio
async def test_scan_url(monkeypatch):

    async def mock_fetch(url):

        request = httpx.Request("GET", url)

        return httpx.Response(
            status_code=200,
            headers={
                "Content-Security-Policy":
                    "default-src 'self'; "
                    "script-src 'self' 'unsafe-inline'; "
                    "object-src 'none'; "
                    "base-uri 'self'"
            },
            request=request
        )

    monkeypatch.setattr(
        "app.services.security_scanner.fetch_target",
        mock_fetch
    )

    result = await scan_url(
        "http://127.0.0.1:8001/scenario/2"
    )

    assert result["status_code"] == 200

    assert result["scan_type"] == "website"

    assert any(
        finding["issue"] == "unsafe-inline"
        for finding in result["csp_findings"]
    )

def test_https_missing_hsts_reported_once():
    import httpx

    from app.services.security_scanner import analyze_response

    request = httpx.Request(
        "GET",
        "https://example.com"
    )

    response = httpx.Response(
        status_code=200,
        request=request,
        headers={
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'self'; "
                "object-src 'none'; "
                "base-uri 'self'"
            ),
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()"
        }
    )

    result = analyze_response(response)

    # HSTS must not appear in header findings.
    assert not any(
        finding["header"] == "Strict-Transport-Security"
        for finding in result["header_findings"]
    )

    # HTTPS analyzer must detect missing HSTS.
    assert sum(
        finding["issue"] == "Missing HSTS"
        for finding in result["https_findings"]
    ) == 1

    # Exactly one medium-severity finding.
    assert result["security_score"]["severity_counts"]["medium"] == 1

    assert result["security_score"]["score"] == 92