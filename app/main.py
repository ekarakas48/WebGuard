from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.services.security_scanner import scan_website


BASE_DIR = Path(__file__).resolve().parent

templates = Jinja2Templates(
    directory=str(BASE_DIR / "templates")
)

app = FastAPI(
    title="WebGuard",
    description="Passive Web Security Configuration Analyzer",
    version="0.3.0"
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


@app.get("/")
def home():
    return {
        "project": "WebGuard",
        "status": "running",
        "version": "0.3.0",
        "dashboard": "/dashboard"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


@app.get("/analyze")
async def analyze(
    scenario: int | None = Query(
        default=None,
        ge=1,
        le=10
    )
):
    try:
        return await scan_website(scenario)

    except httpx.RequestError:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the test application."
        )


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    scenario: int | None = Query(
        default=None,
        ge=1,
        le=10
    )
):
    result = None
    error = None

    if scenario is not None:
        try:
            result = await scan_website(scenario)

        except httpx.RequestError:
            error = "Could not connect to the test application."

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "scenarios": SCENARIOS,
            "selected_scenario": scenario,
            "result": result,
            "error": error
        }
    )