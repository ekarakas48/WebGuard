# WebGuard — Final Project Report

**Course:** BIL 420/520 — Introduction to Cybersecurity

**Project:** Passive Web Security Configuration Analyzer

**Author:** Ece Karakaş

**University:** TOBB University of Economics and Technology

**Submission:** December 2026

### Abstract

WebGuard is a Python/FastAPI web application that performs passive checks of selected HTTP response security configurations. Users enter a URL into a web dashboard; the system retrieves the response headers and evaluates selected HTTP security headers, Content Security Policy (CSP) directives, cookie attributes, and HTTPS/HSTS settings. It reports findings with severity labels, descriptions, remediation suggestions, and a project-defined score between 0 and 100. The project includes ten controlled security configurations, automated tests, and comparative evaluations.

## 1. Purpose and scope

Missing or incorrectly configured security controls can weaken a web application's defenses. WebGuard was built to illustrate how response-header choices affect security findings through passive response inspection. The project aims to (1) inspect selected HTTP configurations, (2) explain and prioritize findings, (3) report a reproducible score, and (4) compare deliberately insecure and more restrictive configurations.

The motivating question was whether one tool could illustrate the difference between a missing control, a present control with a permissive value, and a more restrictive configuration. The project also asks how those observations compare with those of a separate assessment tool. The unit of analysis is one HTTP response. This makes each observation traceable to the target URL and the response headers that the scanner received.

## 2. Approach and implementation

The implementation uses **Python**, **FastAPI**, **HTTPX**, **aiohttp**, **Jinja2/Bootstrap**, and **pytest**. The FastAPI application provides a URL-based dashboard, scenario-selection interface, and JSON endpoints. Analysis modules separately examine headers, CSP, cookies, and HTTPS/HSTS. A common scoring service assigns penalties based on finding severity. A controlled local FastAPI application supplies ten reproducible test configurations.

External HTTPS scanning requires explicit host allowlisting using `WEBGUARD_ALLOWED_HOSTS`. The external fetcher uses a custom DNS resolver to reject non-global IP addresses, TLS verification, disabled automatic redirects, disabled environment proxies, and request timeouts.

### Request and analysis flow

| Stage | Responsibility |
|---|---|
| Target selection | Validate a submitted URL or select one of the controlled scenarios. |
| Response retrieval | Retrieve the local response with HTTPX or fetch allowlisted HTTPS with aiohttp. |
| Analysis | Inspect general headers, CSP directives, individual cookie values, and transport settings. |
| Reporting | Present findings, remediation guidance, severity counts, score, and grade. |

URL entry creates a server-side request. The allowlist restricts which external hosts can use the live fetch path, and the resolver checks the returned addresses for global scope. With redirect following disabled, the dashboard describes the first response. Operators can therefore associate each finding with the headers actually retrieved for the submitted URL.

The analyzers share an aggregation step but have separate responsibilities. The scanner filters HSTS out of the generic header results so that the transport analyzer owns the corresponding score deductions. It also keeps individual Set-Cookie values separate, preserving the relationship between each cookie and its attributes.

## 3. Detection rules and scoring

| Control | Examples of WebGuard checks |
|---|---|
| Security headers | Missing CSP, X-Content-Type-Options, Referrer-Policy, or Permissions-Policy. Selected header values are also inspected. |
| CSP directives | Selected uses of unsafe-inline and unsafe-eval, wildcard script sources, and missing script, object, or base URI restrictions. |
| Cookie attributes | Missing Secure, HttpOnly, or SameSite, and selected invalid attribute combinations. |
| HTTPS and HSTS | HTTP response URL, missing HSTS on HTTPS, or missing, invalid, disabled, or short max-age. |

CSP illustrates why detecting a header's presence is only the first step. WebGuard considers selected directive fallbacks and nonce or hash expressions when inspecting policy values. The W3C CSP specification describes broader browser policy processing [1]. WebGuard's findings reflect the subset implemented by its rules.

The transport analyzer considers HSTS for HTTPS responses, consistent with the role of secure transport in RFC 6797 [2]. On local HTTP, it reports the response's scheme. The report label “HTTPS not enabled” describes the URL that was requested. Determining whether another URL on the same host offers HTTPS or redirects requests requires a separate measurement.

The scoring service starts from 100 and deducts 15 points per high finding, 8 per medium finding, 3 per low finding, and 1 per informational finding. Headers marked as present contribute no penalty. The minimum score is zero. The A, B, C, and D thresholds are 90, 75, 60, and 40, respectively. Lower scores are graded F.

A cookie missing Secure and configured with SameSite=None can incur two penalties because the rules report both conditions. Reading the findings alongside the grade clarifies how related observations contribute to the total.

## 4. Evaluation methodology

### Controlled detection

The local fixture defines ten response configurations. Scenarios 1–7 each target one expected finding, Scenario 8 produces two cookie findings, Scenario 9 combines several configuration issues, and Scenario 10 supplies a restrictive baseline. The evaluation script uses FastAPI's TestClient to obtain each fixture's response and compares a set of detected labels with a predefined expected set. The detection metrics exclude the transport analyzer because the fixtures use local HTTP.

An expected label reported by the analyzer is a true positive. An unexpected label is a false positive, and an omitted expected label is a false negative. An exact match requires equality of the expected and detected sets. Counts are summed across the ten scenarios before calculating precision as TP divided by TP + FP and recall as TP divided by TP + FN. F1 is the harmonic mean of precision and recall.

### Two complementary comparisons

The full scans of Scenarios 9 and 10 include the transport penalty. Both scenarios come from the same fixture application and share the same HTTP setup, so their score difference can be traced to the selected changes in response headers and cookies.

The saved Mozilla HTTP Observatory CLI run evaluates the same ten endpoints with a distinct set of rules [3]. Its detailed results allow comparison of overlapping findings, and its scores show the relative ordering of the two composite scenarios. A separate, dated HTTPS observation exercises WebGuard's external request path.

## 5. Controlled results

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

The counts apply to the predefined fixtures. Scenario 8 contributes two true positives, Scenario 9 contributes seven, and Scenario 10 has an empty finding set within the measured scope.

### Configuration comparison

| Metric | Scenario 9 (insecure) | Scenario 10 (restrictive) |
|---|---:|---:|
| Configuration score | 11/100 (F) | 85/100 (B) |
| Findings | 8 | 1 |
| High | 5 | 1 |
| Medium | 1 | 0 |
| Low | 2 | 0 |

**Score change: +74 points.** Both scenarios receive the same **HTTPS not enabled** finding for local HTTP.

Scenario 9 loses 89 points across five high, one medium, and two low findings. Scenario 10 loses 15 points for its HTTP response URL. The 74-point increase is the sum of the deductions removed by the selected configuration changes. It isolates the response of the scoring rules while the fixture's transport stays constant.

The complete label sets are available in results/evaluation.json and results/evaluation.csv. The severity and score details are available in results/configuration_comparison.json.

## 6. Mozilla HTTP Observatory comparison

The project recorded ten local scans using Mozilla HTTP Observatory CLI v1.7.2. The score and grade for each scenario come from the saved local comparison results.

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

The tools reported corresponding issues for missing CSP, unsafe-inline, unsafe-eval, missing X-Content-Type-Options, and cookies missing Secure or HttpOnly. In Scenario 4, WebGuard reported a wildcard script source, and Observatory returned the category csp-implemented-with-unsafe-inline. The example shows why a comparison needs the underlying policy and labels as well as the final grades.

Observatory ranked Scenario 10 above Scenario 9, as WebGuard did. Observatory also reported failures for redirection, HSTS, and framing protection in Scenario 10. Local HTTP and the different coverage of the two tools help explain the difference in grades. The raw Observatory records are available in results/mozilla and the comparison summary in results/mozilla_comparison.csv.

## 7. External HTTPS observation and limitations

### Recorded external observation

The project notes from November 29, 2026 record HTTP 200 and 63/100 (C) for WebGuard's analysis of https://example.com. WebGuard reported missing CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and HSTS. The notes record 10/100 (F) and seven of twelve checks passed in Observatory. The two tools agreed on the absence of CSP, HSTS, X-Content-Type-Options, and Referrer-Policy. The notes also record that the evaluated response contained no cookies.

The repository contains the raw records for the local scenarios. The raw external responses and Observatory output are unavailable there, so the HTTPS result is presented as a dated observation from the project notes.

### Limits of the evidence

The fixtures were designed alongside the detection rules. This makes them suitable for regression checks and gives limited evidence for responses from other applications. Different routes or sessions may use different headers and cookies. The selective CSP, Referrer-Policy, and Permissions-Policy checks can also miss or misinterpret policy edge cases.

The score describes the rules triggered by a response. Application behavior, deployment security, and attack likelihood require additional evidence. WebGuard's request restrictions are designed for authorized use in the project setting. A public deployment would require a separate assessment of network controls and deployment assumptions.

## 8. Lessons learned and conclusion

### Separate individual observations from combined effects

A focused scenario makes it easier to attribute a finding to one response change. Scenario 8 showed that separate rules can flag related cookie conditions, and Scenario 9 showed how those observations accumulate in the score. Scenario 10 supplied a baseline for the measured checks. A broader evaluation would benefit from independently written expected outcomes and additional cases with legitimate policy variations.

### Keep findings visible alongside the grade

The HTTP penalty explains why the restrictive fixture scored 85 even though its measured header, CSP, and cookie finding set was empty. The Observatory comparison showed that broader coverage can produce a lower grade for the same response. A report is easier to interpret when it shows the affected control, severity, and reason for the finding next to the score.

### Preserve evidence at the level needed for comparison

Different labels can describe related observations, as the wildcard CSP case illustrated. The raw fixture results make it possible to investigate those differences in context. The historical HTTPS check also demonstrates the value of preserving the response, date, and tool output together. Keeping those records makes a later comparison more informative when a site or tool has changed.

### Conclusion

WebGuard met the project's objective of presenting selected HTTP configuration findings with remediation guidance. The ten-fixture evaluation verified the expected detection behavior on that dataset. The paired configuration comparison demonstrated the response of the scoring rules to specific improvements, and the Observatory results identified where the tools agreed and where their scope or classification differed. These results provide a baseline for evaluating the analyzer against a wider and independently designed collection of responses.

## 9. Reproducibility and references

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

### Saved Observatory records

Run `python -m scripts.compare_mozilla` to regenerate the CSV summary from the ten JSON files in `results/mozilla/`. The records were collected with Mozilla HTTP Observatory CLI v1.7.2 against the local scenarios.

### Automated test evidence

The project notes record 68 passing tests and one Starlette TestClient deprecation warning. During final report verification, 55 tests passed in a run that omitted the dashboard and scenario TestClient modules because the full run stalled at the first dashboard test. Direct analysis of the ten fixture responses reproduced the detection results and both configuration scores.

### References

[1] W3C Web Application Security Working Group. *Content Security Policy Level 3*, Working Draft. <https://www.w3.org/TR/CSP3/>

[2] J. Hodges, C. Jackson, and A. Barth. *HTTP Strict Transport Security (HSTS)*, RFC 6797, November 2012. <https://www.rfc-editor.org/rfc/rfc6797>

[3] MDN. *HTTP Observatory*, implementation and CLI documentation. <https://github.com/mdn/mdn-http-observatory>
