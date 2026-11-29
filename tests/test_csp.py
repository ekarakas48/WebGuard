import pytest

from app.analyzers.csp_analyzer import analyze_csp


@pytest.mark.parametrize(
    "csp, expected_issue",
    [
        (
            "script-src 'unsafe-inline'",
            "unsafe-inline"
        ),
        (
            "script-src 'unsafe-eval'",
            "unsafe-eval"
        ),
        (
            "script-src *",
            "Wildcard script source"
        ),
        (
            "img-src 'self'",
            "Missing script restrictions"
        ),
        (
            "script-src 'self'",
            "Missing object restrictions"
        ),
        (
            "object-src *; default-src 'self'",
            "Wildcard object source"
        ),
        (
            "default-src 'self'; object-src 'none'",
            "Missing base-uri"
        ),
    ]
)
def test_csp_detects_issues(csp, expected_issue):
    findings = analyze_csp(csp)

    issues = [finding["issue"] for finding in findings]

    assert expected_issue in issues


def test_restrictive_csp():
    csp = (
        "default-src 'self'; "
        "script-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'"
    )

    findings = analyze_csp(csp)

    assert findings == []


def test_object_src_fallback():
    csp = (
        "default-src 'self'; "
        "script-src 'self'; "
        "base-uri 'self'"
    )

    findings = analyze_csp(csp)

    issues = [finding["issue"] for finding in findings]

    assert "Missing object restrictions" not in issues


def test_nonce_with_unsafe_inline():
    csp = (
        "default-src 'self'; "
        "script-src 'nonce-abc123' 'unsafe-inline'; "
        "object-src 'none'; "
        "base-uri 'self'"
    )

    findings = analyze_csp(csp)

    issues = [finding["issue"] for finding in findings]

    assert "unsafe-inline" not in issues


def test_duplicate_directives():
    csp = (
        "script-src 'self'; "
        "script-src 'unsafe-inline'; "
        "object-src 'none'; "
        "base-uri 'self'"
    )

    findings = analyze_csp(csp)

    issues = [finding["issue"] for finding in findings]

    assert "unsafe-inline" not in issues