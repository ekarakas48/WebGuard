from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="WebGuard Security Test Targets")


SECURE_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'"
)


SCENARIOS = {
    1: "Missing CSP",
    2: "CSP unsafe-inline",
    3: "CSP unsafe-eval",
    4: "CSP wildcard script source",
    5: "Missing X-Content-Type-Options",
    6: "Cookie missing Secure",
    7: "Cookie missing HttpOnly",
    8: "SameSite=None without Secure",
    9: "Multiple security misconfigurations",
    10: "Restrictive baseline configuration"
}


@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <html>
        <body>
            <h1>WebGuard Test Application</h1>
            <p>Available scenarios: /scenario/1 to /scenario/10</p>
        </body>
    </html>
    """


@app.get("/scenario/{scenario_id}", response_class=HTMLResponse)
def test_scenario(scenario_id: int):

    if scenario_id not in SCENARIOS:
        raise HTTPException(
            status_code=404,
            detail="Scenario not found"
        )

    html = f"""
    <html>
        <head>
            <title>WebGuard Test Scenario {scenario_id}</title>
        </head>
        <body>
            <h1>Scenario {scenario_id}</h1>
            <p>{SCENARIOS[scenario_id]}</p>
        </body>
    </html>
    """

    response = HTMLResponse(content=html)

    # Baseline security headers
    response.headers["Content-Security-Policy"] = SECURE_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=()"

    # Baseline cookie
    secure = True
    httponly = True
    samesite = "lax"

    if scenario_id == 1:
        del response.headers["Content-Security-Policy"]

    elif scenario_id == 2:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "object-src 'none'; "
            "base-uri 'self'"
        )

    elif scenario_id == 3:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-eval'; "
            "object-src 'none'; "
            "base-uri 'self'"
        )

    elif scenario_id == 4:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src *; "
            "object-src 'none'; "
            "base-uri 'self'"
        )

    elif scenario_id == 5:
        del response.headers["X-Content-Type-Options"]

    elif scenario_id == 6:
        secure = False

    elif scenario_id == 7:
        httponly = False

    elif scenario_id == 8:
        secure = False
        samesite = "none"

    elif scenario_id == 9:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
        )
        del response.headers["Referrer-Policy"]
        secure = False
        httponly = False
        samesite = "none"

    response.set_cookie(
        key="session_id",
        value="dummy_test_session",
        secure=secure,
        httponly=httponly,
        samesite=samesite
    )

    return response