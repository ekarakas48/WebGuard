# WebGuard 🛡️
### Passive Web Security Configuration Analyzer

WebGuard is a Python-based web application developed for the Introduction to Cybersecurity course (BIL 420/520) at TOBB University of Economics and Technology.

The project aims to identify missing or potentially insecure security configurations in HTTP responses without performing attacks or exploiting vulnerabilities.

WebGuard provides security findings, severity classifications, explanations, recommendations, and a configuration-based security score through a web dashboard.

## Features

### HTTP Security Header Analysis

WebGuard checks the following HTTP response headers:

- Content-Security-Policy (CSP)
- Strict-Transport-Security (HSTS)
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy

In addition to detecting missing headers, WebGuard performs selected configuration checks.

### CSP Configuration Analysis

The CSP analyzer detects potentially risky configurations, including:

- `unsafe-inline`
- `unsafe-eval`
- Wildcard script sources
- Missing script restrictions
- Missing object restrictions
- Missing `base-uri`

The analyzer considers selected CSP fallback rules and nonce/hash expressions. It is not a complete CSP parser or browser-policy evaluator.

### Cookie Security Analysis

WebGuard examines HTTP Set-Cookie headers and checks:

- Secure
- HttpOnly
- SameSite
- Invalid SameSite configurations

The analyzer provides findings and recommendations based on these attributes.

### HTTPS and HSTS Analysis

WebGuard checks whether the analyzed URL uses HTTPS and evaluates selected HSTS configurations, including missing, invalid, disabled, or short `max-age` values.

### Security Scoring

WebGuard calculates a configuration score between 0 and 100 using predefined severity weights.

| Severity | Penalty |
|---|---:|
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Info | 1 |

The score is intended for comparing configurations within WebGuard. It is not a certification of website security.

### Web Dashboard

The dashboard allows users to:

- Enter an authorized test URL.
- Start a passive configuration analysis.
- View identified security issues.
- Read explanations and recommendations.
- Examine the configuration score.
- Access controlled test scenarios.

## Technology Stack

- Python
- FastAPI
- HTTPX
- Jinja2
- Bootstrap
- pytest
- Git and GitHub

## Project Structure

```text
WebGuard/
├── app/
│   ├── analyzers/
│   │   ├── header_analyzer.py
│   │   ├── csp_analyzer.py
│   │   ├── cookie_analyzer.py
│   │   └── https_analyzer.py
│   ├── services/
│   │   ├── security_scanner.py
│   │   ├── url_validator.py
│   │   └── scoring.py
│   ├── templates/
│   │   ├── dashboard.html
│   │   └── website.html
│   └── main.py
├── test_targets/
│   └── vulnerable_app.py
├── tests/
├── scripts/
│   └── evaluate_scenarios.py
├── results/
├── requirements.txt
└── README.md
```

## Installation

Clone the repository:

```bash
git clone git@github.com:ekarakas48/WebGuard.git
cd WebGuard
```

Create and activate a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running WebGuard

Start the WebGuard backend:

```bash
uvicorn app.main:app --reload --port 8000
```

In a second terminal, start the controlled test application:

```bash
uvicorn test_targets.vulnerable_app:app --reload --port 8001
```

Open the following addresses in a browser:

| Page | Address |
|---|---|
| Main dashboard | http://127.0.0.1:8000/dashboard |
| Test scenarios | http://127.0.0.1:8000/test-scenarios |
| API documentation | http://127.0.0.1:8000/docs |

Example test URL:

```text
http://127.0.0.1:8001/scenario/2
```

## Controlled Security Test Scenarios

The test application provides 10 configurations.

| Scenario | Configuration |
|---|---|
| 1 | Missing CSP |
| 2 | CSP with unsafe-inline |
| 3 | CSP with unsafe-eval |
| 4 | Wildcard script source |
| 5 | Missing X-Content-Type-Options |
| 6 | Cookie missing Secure |
| 7 | Cookie missing HttpOnly |
| 8 | SameSite=None without Secure |
| 9 | Multiple security misconfigurations |
| 10 | Restrictive baseline configuration |

These scenarios are used to evaluate WebGuard in a controlled environment.

## Testing

Run all automated tests:

```bash
python -m pytest tests/ -q
```

Latest verified result:

```text
62 passed, 1 warning
```

Run the scenario evaluation:

```bash
python -m scripts.evaluate_scenarios
```

### Controlled Evaluation Results

The initial evaluation of 10 controlled configurations produced:

| Metric | Result |
|---|---:|
| Scenarios | 10 |
| Exact matches | 10 |
| True positives | 16 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 100% |
| Recall | 100% |
| F1-score | 100% |

These results apply only to the predefined evaluation dataset. They do not establish the accuracy of WebGuard on arbitrary real-world websites.

The evaluation excludes HTTPS/HSTS findings from the local HTTP scenario metrics.

## Security Restrictions

WebGuard is designed for passive configuration analysis.

In the current release, URL scanning is restricted to the controlled local test application at `127.0.0.1:8001`.

External URL scanning is disabled because additional network-level protections are required to address SSRF risks, including DNS rebinding and destination IP validation.

WebGuard should not be deployed as a publicly accessible URL scanning service in its current form.

Only systems owned by the developer or explicitly authorized for testing should be analyzed.

## Known Limitations

- External website scanning is disabled in the current release.
- CSP analysis covers selected directives and does not fully reproduce browser CSP enforcement.
- Permissions-Policy analysis is limited.
- HTTPS/HSTS analysis has been unit-tested, but a complete real-world HTTPS validation environment has not yet been evaluated.
- Security scores use project-defined weights.
- The current evaluation dataset contains only 10 controlled configurations.
- Mozilla Observatory comparison remains future work.
- A dependency compatibility warning may appear when running tests.

## Future Improvements

Potential improvements include:

- Secure external URL scanning with network-level SSRF protections.
- Expanded CSP and Permissions-Policy parsing.
- Real HTTPS test environments.
- Comparative evaluation using Mozilla HTTP Observatory.
- Additional controlled test configurations.
- Optional configuration analysis of self-hosted AI chat interfaces.

## Author

Ece Karakaş  
Computer Engineering  
TOBB University of Economics and Technology

Course: Introduction to Cybersecurity — BIL 420/520