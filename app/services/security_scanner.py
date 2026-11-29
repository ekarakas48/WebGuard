import httpx

from app.analyzers.header_analyzer import analyze_headers
from app.analyzers.csp_analyzer import analyze_csp
from app.analyzers.cookie_analyzer import analyze_cookies
from app.analyzers.https_analyzer import analyze_https
from app.services.scoring import calculate_security_score
from app.services.url_validator import validate_target_url
from urllib.parse import urlsplit
from app.services.secure_fetcher import fetch_external_https


BASE_TARGET = "http://127.0.0.1:8001"


def analyze_response(response: httpx.Response) -> dict:
    """
    Run all WebGuard analyzers on an HTTP response.
    """

    headers = dict(response.headers)

    # 1. HTTP security headers
    header_findings = analyze_headers(headers)

    # HSTS is evaluated exclusively by HTTPS Analyzer.
    # Avoid duplicate findings and score penalties.

    header_findings = [
        finding
        for finding in header_findings
        if finding["header"] != "Strict-Transport-Security"
    ]

    # 2. CSP configuration
    csp_value = response.headers.get(
        "content-security-policy"
    )

    csp_findings = (
        analyze_csp(csp_value)
        if csp_value
        else []
    )

    # 3. Cookie security
    cookie_headers = response.headers.get_list(
        "set-cookie"
    )

    cookie_findings = analyze_cookies(
        cookie_headers
    )

    # 4. HTTPS / HSTS
    https_findings = analyze_https(
        str(response.url),
        headers
    )

    # 5. Security scoring
    security_score = calculate_security_score(
        header_findings,
        csp_findings,
        cookie_findings,
        https_findings
    )

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "header_findings": header_findings,
        "csp_findings": csp_findings,
        "cookie_findings": cookie_findings,
        "https_findings": https_findings,
        "security_score": security_score
    }


async def fetch_target(target_url: str) -> httpx.Response:
    """
    Fetch a target without following redirects.

    Only call this function with trusted, authorized targets.
    """

    async with httpx.AsyncClient(
        timeout=5.0,
        follow_redirects=False,
        trust_env=False
    ) as client:

        response = await client.get(target_url)

    return response


async def scan_website(scenario_id: int | None = None):
    """
    Scan one of the controlled test scenarios.
    """

    if scenario_id is None:
        target_url = BASE_TARGET + "/"

    elif 1 <= scenario_id <= 10:
        target_url = (
            f"{BASE_TARGET}/scenario/{scenario_id}"
        )

    else:
        raise ValueError(
            "Scenario ID must be between 1 and 10."
        )

    response = await fetch_target(target_url)

    result = analyze_response(response)
    result["scenario_id"] = scenario_id

    return result


async def scan_url(url: str):
    """
    Scan a validated local or authorized HTTPS target.
    """

    validated_url = validate_target_url(url)

    parsed = urlsplit(validated_url)

    if (
        parsed.hostname == "127.0.0.1"
        and parsed.port == 8001
    ):
        response = await fetch_target(validated_url)

    else:
        response = await fetch_external_https(validated_url)

    result = analyze_response(response)

    result["scan_type"] = "website"

    return result