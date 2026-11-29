from fastapi import FastAPI, HTTPException, Query
import httpx

from app.services.security_scanner import scan_website


app = FastAPI(
    title="WebGuard",
    description="Passive Web Security Configuration Analyzer",
    version="0.2.0"
)


@app.get("/")
def home():
    return {
        "project": "WebGuard",
        "status": "running",
        "version": "0.2.0",
        "message": "WebGuard Security Analyzer is ready!"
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
        result = await scan_website(scenario)
        return result

    except httpx.RequestError:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the test application."
        )