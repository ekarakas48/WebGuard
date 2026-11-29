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

### 6.6 Controlled Scenario Comparison with Mozilla HTTP Observatory

To evaluate WebGuard's detection capabilities against an established security assessment tool, all ten controlled security configurations were analyzed using Mozilla HTTP Observatory CLI (v1.7.2).

Both WebGuard and Mozilla Observatory were executed against the same locally hosted HTTP test application at `127.0.0.1:8001`.

All ten Mozilla Observatory scans completed successfully.

#### Comparison Results

| Scenario | Security Configuration | Mozilla Score | Mozilla Grade |
|---|---|---:|---|
| 1 | Missing Content-Security-Policy | 15/100 | F |
| 2 | CSP unsafe-inline | 20/100 | F |
| 3 | CSP unsafe-eval | 30/100 | D |
| 4 | Wildcard script source | 20/100 | F |
| 5 | Missing X-Content-Type-Options | 35/100 | D |
| 6 | Cookie missing Secure | 0/100 | F |
| 7 | Cookie missing HttpOnly | 10/100 | F |
| 8 | SameSite=None without Secure | 0/100 | F |
| 9 | Multiple security misconfigurations | 0/100 | F |
| 10 | Restrictive security configuration | 40/100 | D+ |

#### Detection Comparison

WebGuard detected all 16 expected security findings in the predefined controlled evaluation dataset.

Mozilla Observatory independently identified several corresponding security configuration problems, including:

\- Missing Content-Security-Policy in Scenario 1.

\- CSP unsafe-inline in Scenario 2.

\- CSP unsafe-eval in Scenario 3.

\- Missing X-Content-Type-Options in Scenario 5.

\- Cookies without the Secure attribute in Scenario 6.

\- Cookies without the HttpOnly attribute in Scenario 7.

The results also revealed differences between the two tools.

For example, WebGuard identified a wildcard script source in Scenario 4, while Mozilla Observatory classified its CSP result as `csp-implemented-with-unsafe-inline`.

This difference demonstrates that the tools do not always classify CSP configurations in the same way.

#### Insecure vs. Restrictive Configuration

An important result was observed when comparing Scenario 9 and Scenario 10.

| Metric | Scenario 9 | Scenario 10 |
|---|---:|---:|
| WebGuard Score | 11/100 | 85/100 |
| Mozilla Observatory Score | 0/100 | 40/100 |
| WebGuard Grade | F | B |
| Mozilla Grade | F | D+ |
| WebGuard Findings | 8 | 1 |

Both tools assigned a higher security score to Scenario 10 than Scenario 9.

WebGuard reported a 74-point improvement, while Mozilla Observatory reported a 40-point improvement.

These results indicate that both tools distinguish between the deliberately insecure and more restrictive configurations.

However, the numerical score differences should not be directly compared because the tools use different scoring methodologies.

#### Evaluation Limitations

The controlled test application operates over local HTTP rather than HTTPS.

Consequently, Mozilla Observatory reports failures related to HTTPS redirection and HSTS even for otherwise restrictive configurations.

Mozilla Observatory also evaluates security mechanisms that WebGuard does not currently assess, including clickjacking protections.

The controlled scenarios were designed alongside WebGuard's detection rules. Therefore, the 100% precision, recall, and F1-score results represent performance on this predefined evaluation dataset rather than general detection accuracy.

#### Summary

The comparison demonstrates that WebGuard can detect selected HTTP security misconfigurations consistently with several corresponding Mozilla Observatory findings.

The experiment also highlights differences in CSP classification, scoring methodology, and overall assessment coverage.

Overall, the ten-scenario comparison provides measurable evidence supporting WebGuard's core functionality and identifies areas for potential future improvement.

## 7. Limitations and ethical considerations

\- All external targets must be explicitly authorized and allowlisted. Do not use WebGuard to scan systems without permission.

\- Response-header analysis alone does not establish that a website is secure.

\- The custom DNS resolver and URL validator reduce SSRF exposure but have not been subjected to a complete adversarial assessment or a production network egress policy.

\- Redirects are not followed; a redirect response cannot be treated as a scan of its destination.

\- Current CSP, Referrer-Policy, and Permissions-Policy checks are selective and can miss or misinterpret valid edge cases.

\- The scoring method is heuristic and differs from Mozilla Observatory's.

\- The controlled test dataset is small and designed alongside the analyzer; independent test sets would provide stronger evidence.

\- HTTP-to-HTTPS redirection, clickjacking controls, CORS, and several cross-origin security policies are currently outside project scope.

## 8. Conclusion

WebGuard successfully implements the central objectives defined in the project proposal. The application performs passive security configuration analysis, identifies selected HTTP security issues, provides explanations and remediation recommendations, and presents results through a web dashboard.

The project was evaluated using ten controlled security configurations. WebGuard detected all 16 expected findings, achieving 100% precision, recall, and F1-score within the predefined evaluation dataset.

The insecure and restrictive configurations were also compared. WebGuard reported a 74-point improvement between Scenario 9 and Scenario 10.

Additionally, all ten configurations were independently analyzed using Mozilla HTTP Observatory CLI. The comparison demonstrated agreement on several security findings while revealing differences in CSP classification, scoring methodology, and assessment coverage.

These results address the instructor's recommendations to evaluate CSP contents, construct multiple controlled configurations, measure detection performance, and compare results with an established security assessment tool.

WebGuard remains an educational prototype with selective detection capabilities and is not intended to replace comprehensive web security assessment tools.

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

### Mozilla Observatory CLI reproduction

Requires **Node.js 24 or newer** and the local test application running on port 8001.

```bash
nvm use 24
mkdir -p results/mozilla

for i in {1..10}; do
    npx --yes @mdn/mdn-http-observatory \
        "127.0.0.1:8001/scenario/$i" \
        > "results/mozilla/scenario_${i}.json"
done

python -m scripts.compare_mozilla
```

The external HTTPS test additionally requires setting `WEBGUARD_ALLOWED_HOSTS` to a host the operator is authorized to inspect and restarting WebGuard in that environment.
