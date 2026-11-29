from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.get("/", response_class=HTMLResponse)
def home():

    html_content = """
    <html>
        <head>
            <title>WebGuard Test Application</title>
        </head>
        <body>
            <h1>Vulnerable Test Application</h1>
            <p>This application is used for WebGuard testing.</p>
        </body>
    </html>
    """

    response = HTMLResponse(content=html_content)

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
    )

    response.set_cookie(
        key="session_id",
        value="test_session_123",
        secure=False,
        httponly=False,
        samesite="none"
    )

    return response