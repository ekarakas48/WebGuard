from app.analyzers.https_analyzer import analyze_https


def get_issues(findings):
    return [finding["issue"] for finding in findings]


def test_http_url():
    findings = analyze_https(
        "http://example.com",
        {}
    )

    assert "HTTPS not enabled" in get_issues(findings)


def test_https_without_hsts():
    findings = analyze_https(
        "https://example.com",
        {}
    )

    assert "Missing HSTS" in get_issues(findings)


def test_hsts_without_max_age():
    findings = analyze_https(
        "https://example.com",
        {"Strict-Transport-Security": "includeSubDomains"}
    )

    assert "Missing HSTS max-age" in get_issues(findings)


def test_hsts_disabled():
    findings = analyze_https(
        "https://example.com",
        {"Strict-Transport-Security": "max-age=0"}
    )

    assert "HSTS disabled" in get_issues(findings)


def test_short_hsts():
    findings = analyze_https(
        "https://example.com",
        {"Strict-Transport-Security": "max-age=100"}
    )

    assert "Short HSTS max-age" in get_issues(findings)


def test_invalid_hsts():
    findings = analyze_https(
        "https://example.com",
        {"Strict-Transport-Security": "max-age=abc"}
    )

    assert "Invalid HSTS max-age" in get_issues(findings)


def test_secure_hsts():
    findings = analyze_https(
        "https://example.com",
        {
            "Strict-Transport-Security":
                "max-age=31536000; includeSubDomains"
        }
    )

    assert findings == []