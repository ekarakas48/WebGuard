import pytest
from fastapi.testclient import TestClient

from test_targets.vulnerable_app import app

from app.analyzers.header_analyzer import analyze_headers
from app.analyzers.csp_analyzer import analyze_csp
from app.analyzers.cookie_analyzer import analyze_cookies


client = TestClient(app)


EXPECTED_ISSUES = {
    1: "Content-Security-Policy",
    2: "unsafe-inline",
    3: "unsafe-eval",
    4: "Wildcard script source",
    5: "X-Content-Type-Options",
    6: "Missing Secure",
    7: "Missing HttpOnly",
    8: "SameSite=None without Secure",
    9: "unsafe-inline",
    10: None
}


def collect_issues(response):

    issues = []

    headers = analyze_headers(dict(response.headers))

    for finding in headers:
        if finding["status"] == "missing":
            issues.append(finding["header"])

    csp = response.headers.get("content-security-policy")

    if csp:
        for finding in analyze_csp(csp):
            issues.append(finding["issue"])

    cookies = response.headers.get_list("set-cookie")

    for finding in analyze_cookies(cookies):
        issues.append(finding["issue"])

    return issues


@pytest.mark.parametrize(
    "scenario_id,expected",
    EXPECTED_ISSUES.items()
)
def test_security_scenarios(scenario_id, expected):

    response = client.get(f"/scenario/{scenario_id}")

    assert response.status_code == 200

    issues = collect_issues(response)

    if expected is None:
        # Scenario 10 should have no header/CSP/cookie findings,
        # except for HSTS presence on this HTTP-only test target.
        assert all(
            issue == "Strict-Transport-Security"
            for issue in issues
        )
    else:
        assert expected in issues