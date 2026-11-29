from app.analyzers.header_analyzer import analyze_headers


def test_missing_headers():

    headers = {
        "Content-Type": "text/html"
    }

    findings = analyze_headers(headers)

    assert len(findings) == 5
    assert all(item["status"] == "missing" for item in findings)


def test_present_csp():

    headers = {
        "Content-Security-Policy": "default-src 'self'"
    }

    findings = analyze_headers(headers)

    csp = next(
        item for item in findings
        if item["header"] == "Content-Security-Policy"
    )

    assert csp["status"] == "present"

def test_invalid_x_content_type_options():

    headers = {
        "X-Content-Type-Options": "invalid"
    }

    findings = analyze_headers(headers)

    xcto = next(
        finding for finding in findings
        if finding["header"] == "X-Content-Type-Options"
    )

    assert xcto["status"] == "misconfigured"
    assert xcto["severity"] == "medium"


def test_valid_x_content_type_options():

    headers = {
        "X-Content-Type-Options": "nosniff"
    }

    findings = analyze_headers(headers)

    xcto = next(
        finding for finding in findings
        if finding["header"] == "X-Content-Type-Options"
    )

    assert xcto["status"] == "present"

def test_weak_referrer_policy():
    headers = {
        "Referrer-Policy": "unsafe-url"
    }

    findings = analyze_headers(headers)

    referrer = next(
        finding for finding in findings
        if finding["header"] == "Referrer-Policy"
    )

    assert referrer["status"] == "weak"


def test_invalid_referrer_policy():
    headers = {
        "Referrer-Policy": "invalid-policy"
    }

    findings = analyze_headers(headers)

    referrer = next(
        finding for finding in findings
        if finding["header"] == "Referrer-Policy"
    )

    assert referrer["status"] == "misconfigured"


def test_secure_referrer_policy():
    headers = {
        "Referrer-Policy": "strict-origin-when-cross-origin"
    }

    findings = analyze_headers(headers)

    referrer = next(
        finding for finding in findings
        if finding["header"] == "Referrer-Policy"
    )

    assert referrer["status"] == "present"


def test_empty_permissions_policy():
    headers = {
        "Permissions-Policy": ""
    }

    findings = analyze_headers(headers)

    permissions = next(
        finding for finding in findings
        if finding["header"] == "Permissions-Policy"
    )

    assert permissions["status"] == "misconfigured"