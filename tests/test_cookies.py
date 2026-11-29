from app.analyzers.cookie_analyzer import analyze_cookies


def test_missing_cookie_attributes():

    cookies = [
        "session_id=abc123; Path=/"
    ]

    findings = analyze_cookies(cookies)

    issues = [finding["issue"] for finding in findings]

    assert "Missing Secure" in issues
    assert "Missing HttpOnly" in issues
    assert "Missing SameSite" in issues


def test_secure_cookie():

    cookies = [
        "session_id=abc123; Secure; HttpOnly; SameSite=Lax"
    ]

    findings = analyze_cookies(cookies)

    assert findings == []


def test_samesite_none_without_secure():

    cookies = [
        "session_id=abc123; HttpOnly; SameSite=None"
    ]

    findings = analyze_cookies(cookies)

    issues = [finding["issue"] for finding in findings]

    assert "SameSite=None without Secure" in issues


def test_invalid_samesite():

    cookies = [
        "session_id=abc123; Secure; HttpOnly; SameSite=Invalid"
    ]

    findings = analyze_cookies(cookies)

    issues = [finding["issue"] for finding in findings]

    assert "Invalid SameSite" in issues


def test_multiple_cookies():

    cookies = [
        "session_id=abc123; Secure; HttpOnly; SameSite=Strict",
        "preferences=dark; SameSite=Lax"
    ]

    findings = analyze_cookies(cookies)

    assert any(
        finding["cookie"] == "preferences"
        and finding["issue"] == "Missing Secure"
        for finding in findings
    )


def test_no_cookies():

    findings = analyze_cookies([])

    assert findings == []