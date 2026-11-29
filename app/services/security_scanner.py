import httpx

from app.analyzers.header_analyzer import analyze_headers
from app.analyzers.csp_analyzer import analyze_csp
from app.analyzers.cookie_analyzer import analyze_cookies
from app.analyzers.https_analyzer import analyze_https
from app.services.scoring import calculate_security_score


BASE_TARGET = "http://127.0.0.1:8001"


async def scan_website(scenario_id: int | None = None):

    if scenario_id is None:
        target_url = BASE_TARGET + "/"

    elif 1 <= scenario_id <= 10:
        target_url = f"{BASE_TARGET}/scenario/{scenario_id}"

    else:
        raise ValueError("Scenario ID must be between 1 and 10.")

    async with httpx.AsyncClient(
        timeout=5.0,
        follow_redirects=False,
        trust_env=False
    ) as client:

        response = await client.get(target_url)

    headers = dict(response.headers)

    # 1. HTTP security header analysis
    header_findings = analyze_headers(headers)

    # 2. CSP configuration analysis
    csp_value = response.headers.get(
        "content-security-policy"
    )

    if csp_value:
        csp_findings = analyze_csp(csp_value)
    else:
        csp_findings = []

    # 3. Cookie security analysis
    set_cookie_headers = response.headers.get_list(
        "set-cookie"
    )

    cookie_findings = analyze_cookies(
        set_cookie_headers
    )

    # 4. HTTPS and HSTS analysis
    https_findings = analyze_https(
        str(response.url),
        headers
    )

    security_score = calculate_security_score(
        header_findings,
        csp_findings,
        cookie_findings,
        https_findings
    )

    return {
        "url": target_url,
        "scenario_id": scenario_id,
        "status_code": response.status_code,
        "header_findings": header_findings,
        "csp_findings": csp_findings,
        "cookie_findings": cookie_findings,
        "https_findings": https_findings,
        "security_score" : security_score
    }