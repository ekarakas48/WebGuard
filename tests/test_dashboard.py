from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_dashboard_loads():
    response = client.get("/dashboard")

    assert response.status_code == 200
    assert "Website Security Analyzer" in response.text
    assert "Website URL" in response.text


def test_scenario_page_loads():
    response = client.get("/test-scenarios")

    assert response.status_code == 200
    assert "Select Test Scenario" in response.text


def test_dashboard_invalid_url():
    response = client.get(
        "/dashboard",
        params={"url": "file:///etc/passwd"}
    )

    assert response.status_code == 200
    assert "Only HTTP and HTTPS URLs are supported" in response.text