# WebGuard — Final Project Report

**Course:** BIL 420/520 — Introduction to Cybersecurity
**Project:** Passive Web Security Configuration Analyzer
**Author:** Ece Karakaş
**University:** TOBB University of Economics and Technology
**Evaluation date:** November 29, 2026

## 1. Abstract

WebGuard is a Python/FastAPI web application that performs passive checks of selected HTTP response security configurations. Users enter a URL into a web dashboard; the system retrieves the response headers and evaluates selected HTTP security headers, Content Security Policy (CSP) directives, cookie attributes, and HTTPS/HSTS settings. It reports findings with severity labels, descriptions, remediation suggestions, and a project-defined score between 0 and 100. The project includes ten controlled security configurations, automated tests, and comparative evaluations.

## 2. Motivation and objectives

Missing or incorrectly configured security controls can weaken a web application's defenses. WebGuard was built to illustrate how response-header choices affect security findings, without attempting exploits. The project aims to (1) inspect selected HTTP configurations, (2) explain and prioritize findings, (3) report a reproducible score, and (4) compare deliberately insecure and more restrictive configurations.

## 3. Architecture and implementation

The implementation uses **Python**, **FastAPI**, **HTTPX**, **aiohttp**, **Jinja2/Bootstrap**, and **pytest**. The FastAPI application provides a URL-based dashboard, scenario-selection interface, and JSON endpoints. Analysis modules separately examine headers, CSP, cookies, and HTTPS/HSTS. A common scoring service assigns penalties based on finding severity. A controlled local FastAPI application supplies ten reproducible test configurations.

External HTTPS scanning requires explicit host allowlisting using `WEBGUARD_ALLOWED_HOSTS`. The external fetcher uses a custom DNS resolver to reject non-global IP addresses, TLS verification, disabled automatic redirects, disabled environment proxies, and request timeouts. This design reduces, but does not eliminate, SSRF and operational risks. WebGuard should be used locally on authorized targets and is **not validated for public multi-user deployment**.

## 4. Detection rules and scoring

The examined controls include: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie `Secure`/`HttpOnly`/`SameSite`, and HTTP versus HTTPS. CSP checks include `unsafe-inline`, `unsafe-eval`, wildcard sources, and selected missing directives or restrictions. Header-value checks are selective, not a complete standards-compliant parser. The current scoring formula starts from 100 points and subtracts **15 (high)**, **8 (medium)**, **3 (low)**, or **1 (info)** per reported finding, clamped to 0–100. The score is an internal comparison aid, not a general security assurance rating.

## 5. Methodology

### 5.1 Controlled detection evaluation

Ten predefined HTTP response configurations were tested against expected findings. The evaluation script records true positives, false positives, false negatives, and exact scenario matches. The evaluation targets selected expected findings and **excludes local HTTP/HTTPS-HSTS findings** from those detection metrics. This is a controlled, developer-defined test set, not an independent benchmark.

### 5.2 Insecure versus restrictive configuration

The same local test application provides **Scenario 9**, containing multiple deliberately insecure settings, and **Scenario 10**, using more restrictive response-header/cookie settings. WebGuard analyzes each configuration and exports `results/configuration_comparison.json`.

### 5.3 Comparison with Mozilla HTTP Observatory

Both tools were used to assess `example.com` on November 29, 2026. The comparison focuses on overlapping checks, rather than directly equating their differently constructed security scores. Observatory also evaluates controls outside WebGuard's current scope.

## 6. Results

### 6.1 Controlled detection results

| Metric | Observed result |
|---|---:|
| Scenarios | 10 |
| Exact matches | 10 / 10 |
| True positives | 16 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 100% |
| Recall | 100% |
| F1 score | 100% |

These figures describe **only the predefined scenario evaluation** and should not be extrapolated to arbitrary websites.

### 6.2 Configuration comparison

| Metric | Scenario 9 (insecure) | Scenario 10 (restrictive) |
|---|---:|---:|
| Configuration score | 11/100 (F) | 85/100 (B) |
| Findings | 8 | 1 |
| High | 5 | 1 |
| Medium | 1 | 0 |
| Low | 2 | 0 |

**Score change: +74 points.** Both scenarios run over local HTTP, so both receive the shared **HTTPS not enabled** finding. The result illustrates WebGuard's response to configuration changes; it is not a measurement of real attack likelihood.

### 6.3 Real HTTPS response analysis

WebGuard successfully requested and analyzed `https://example.com` using an allowlisted HTTPS fetch. The observed response was HTTP 200 with a **WebGuard score of 63/100 (C)**. The observed findings were missing **Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy,** and **Strict-Transport-Security**.

### 6.4 External-tool comparison

In the captured Mozilla HTTP Observatory assessment of `example.com`, the reported score was **10/100 (F)**, with **7 of 12 tests passed**. WebGuard and Observatory agreed on the absence of these four overlapping headers: **CSP, HSTS, X-Content-Type-Options, and Referrer-Policy**. Both observed no cookies for the evaluated response.

Observatory additionally reported problems with HTTP-to-HTTPS redirection and clickjacking protections (`X-Frame-Options` or equivalent CSP `frame-ancestors` restrictions), which WebGuard does not currently assess. The numerical scores **are not directly comparable** because evaluation scope and weighting differ. Agreement on four checks for one site should not be presented as proof of overall accuracy.

### 6.5 Automated tests

The latest shared test run before final documentation reported **68 passed, 1 warning**. The warning was a Starlette/httpx TestClient deprecation warning; it did not fail the tests. Run the complete suite again on the final Git commit and update this section if the outcome changes.

## 7. Limitations and ethical considerations

- All external targets must be explicitly authorized and allowlisted. Do not use WebGuard to scan systems without permission.
- Response-header analysis alone does not establish that a website is secure.
- The custom DNS resolver and URL validator reduce SSRF exposure but have not been subjected to a complete adversarial assessment or a production network egress policy.
- Redirects are not followed; a redirect response cannot be treated as a scan of its destination.
- Current CSP, Referrer-Policy, and Permissions-Policy checks are selective and can miss or misinterpret valid edge cases.
- The scoring method is heuristic and differs from Mozilla Observatory's.
- The controlled test dataset is small and designed alongside the analyzer; independent test sets would provide stronger evidence.
- HTTP-to-HTTPS redirection, clickjacking controls, CORS, and several cross-origin security policies are currently outside project scope.

## 8. Conclusion

WebGuard meets the project proposal's central goals: a functioning passive security configuration analyzer, actionable findings, a web dashboard, a controlled insecure/restrictive comparison, and measured scenario tests. The instructor's recommendations to inspect CSP contents, use 8–10 controlled configurations, measure success, and compare with Mozilla Observatory were addressed. The project remains a prototype and is not a substitute for a comprehensive security audit.

## 9. Reproducibility

From the repository root, activate the virtual environment and install pinned project dependencies. Run the local target and WebGuard in separate terminals:

```bash
uvicorn test_targets.vulnerable_app:app --reload --port 8001
uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000/dashboard` for the main interface and `http://127.0.0.1:8000/test-scenarios` for scenarios. Reproduce checks using:

```bash
python -m pytest tests/ -q
python -m scripts.evaluate_scenarios
python -m scripts.compare_configurations
```

The external HTTPS test additionally requires setting `WEBGUARD_ALLOWED_HOSTS` to a host the operator is authorized to inspect and restarting WebGuard in that environment.
