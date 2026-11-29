import httpx

from app.analyzers.header_analyzer import analyze_headers
from app.analyzers.csp_analyzer import analyze_csp
from app.analyzers.cookie_analyzer import analyze_cookies
from app.analyzers.https_analyzer import analyze_https


ALLOWED_TARGET = "http://127.0.0.1:8001/"


async def scan_website():

    async with httpx.AsyncClient(
        timeout=5.0,
        follow_redirects=False
    ) as client:

        response = await client.get(ALLOWED_TARGET)

    headers = dict(response.headers)

    # 1. Check security header presence
    header_findings = analyze_headers(headers)

    # 2. Analyze CSP configuration
    csp_value = response.headers.get("content-security-policy")

    if csp_value:
        csp_findings = analyze_csp(csp_value)
    else:
        csp_findings = []

    # 3. Analyze cookies
    set_cookie_headers = response.headers.get_list("set-cookie")

    cookie_findings = analyze_cookies(set_cookie_headers)

    https_findings = analyze_https(
        str(response.url),
        dict(response.headers)
    )

    return {
        "url": ALLOWED_TARGET,
        "status_code": response.status_code,
        "header_findings": header_findings,
        "csp_findings": csp_findings,
        "cookie_findings": cookie_findings,
        "https_findings": https_findings
    }