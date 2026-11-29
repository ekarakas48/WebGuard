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

## Final evaluation (November 29, 2026)

The current WebGuard prototype supports **controlled local test URLs** and **explicitly allowlisted external HTTPS domains**. For an authorized external target, configure `WEBGUARD_ALLOWED_HOSTS` before starting the FastAPI server. The external client verifies TLS, checks DNS results for non-global IP addresses, does not follow redirects, and uses timeouts. These protections reduce risk but are **not a guarantee of complete SSRF resistance**; do not expose this prototype as a public URL-scanning service.

Example commands:

```bash
# Terminal 1 — local scenarios
uvicorn test_targets.vulnerable_app:app --reload --port 8001

# Terminal 2 — WebGuard API and dashboard
export WEBGUARD_ALLOWED_HOSTS="example.com"   # authorized target only
uvicorn app.main:app --reload --port 8000

# Terminal 3 — evaluation and tests
python -m pytest tests/ -q
python -m scripts.evaluate_scenarios
python -m scripts.compare_configurations
```

Local test URL: `http://127.0.0.1:8001/scenario/2`
Dashboard: `http://127.0.0.1:8000/dashboard`
Scenario selector: `http://127.0.0.1:8000/test-scenarios`
API documentation: `http://127.0.0.1:8000/docs`

**Verified test evidence:** 68 passed, 1 Starlette/httpx TestClient deprecation warning (re-run on final commit).
**Controlled scenario evaluation:** 10/10 exact matches, TP=16, FP=0, FN=0, Precision/Recall/F1=100% **on the predefined dataset only**.
**Configuration comparison:** Scenario 9 = 11/100 (8 findings); Scenario 10 = 85/100 (1 finding); difference = +74 points. Both run on local HTTP.
**Live HTTPS test:** `https://example.com`, response 200, WebGuard score 63/100 (C).
**Mozilla HTTP Observatory comparison:** `example.com` scored 10/100 (F), 7/12 tests passed; both tools found CSP, HSTS, X-Content-Type-Options, and Referrer-Policy missing. The scores are not numerically comparable due to different criteria and weights.

See `docs/FINAL_REPORT.md` and `results/configuration_comparison.json` for evaluation details.

**Limitations:** Selective header and CSP analysis; no exhaustive policy parser; no HTTP-to-HTTPS redirection or clickjacking assessment; heuristic scoring; limited controlled test dataset. Only perform passive inspections on systems you own or have explicit authorization to test.

## Mozilla HTTP Observatory Comparison

To evaluate WebGuard against an established security assessment
tool, 10 controlled security configurations were analyzed using
both WebGuard and Mozilla HTTP Observatory.

The Mozilla HTTP Observatory CLI (v1.7.2) was executed locally
against the same test endpoints.

### Comparison Results

| Scenario | Security Configuration | Mozilla Score | Mozilla Grade |
|---|---|---:|---|
| 1 | Missing CSP | 15/100 | F |
| 2 | CSP unsafe-inline | 20/100 | F |
| 3 | CSP unsafe-eval | 30/100 | D |
| 4 | Wildcard script source | 20/100 | F |
| 5 | Missing X-Content-Type-Options | 35/100 | D |
| 6 | Cookie missing Secure | 0/100 | F |
| 7 | Cookie missing HttpOnly | 10/100 | F |
| 8 | SameSite=None without Secure | 0/100 | F |
| 9 | Multiple misconfigurations | 0/100 | F |
| 10 | Restrictive configuration | 40/100 | D+ |

### Key Findings

- All 10 controlled scenarios were successfully analyzed by Mozilla Observatory.
- WebGuard detected all 16 expected issues in its predefined evaluation dataset.
- Both tools identified several corresponding CSP and cookie security issues.
- Scenario 10 received the highest Mozilla Observatory score.
- The tools use different security checks and scoring methodologies.
- Scenario 4 demonstrated a classification difference: WebGuard detected a wildcard script source, while Mozilla reported an unsafe-inline CSP result.

### Limitations

The controlled test application runs over HTTP on localhost.
Therefore, HTTPS redirection and HSTS checks affect Mozilla's scores.

The 100% precision, recall, and F1-score reported by WebGuard
apply only to the predefined controlled evaluation dataset.

### Detailed Results

The complete evaluation results are available in:

- `results/evaluation.json`
- `results/configuration_comparison.json`
- `results/mozilla_comparison.csv`
- `results/mozilla/`

See `docs/FINAL_REPORT.md` for the complete technical evaluation.

## Author

Ece Karakaş
Computer Engineering
TOBB University of Economics and Technology

Course: Introduction to Cybersecurity — BIL 420/520
