from app.analyzers.csp_analyzer import analyze_csp


def test_unsafe_inline():

    csp = "default-src 'self'; script-src 'unsafe-inline'"

    findings = analyze_csp(csp)

    assert any(
        finding["issue"] == "unsafe-inline"
        for finding in findings
    )


def test_unsafe_eval():

    csp = "script-src 'self' 'unsafe-eval'"

    findings = analyze_csp(csp)

    assert any(
        finding["issue"] == "unsafe-eval"
        for finding in findings
    )


def test_secure_csp():

    csp = (
        "default-src 'self'; "
        "script-src 'self'; "
        "object-src 'none'"
    )

    findings = analyze_csp(csp)

    assert len(findings) == 0