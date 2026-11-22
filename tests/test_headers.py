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