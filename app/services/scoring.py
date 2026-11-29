SEVERITY_WEIGHTS = {
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1
}


def calculate_security_score(
    header_findings: list,
    csp_findings: list,
    cookie_findings: list,
    https_findings: list
) -> dict:

    all_findings = (
        header_findings
        + csp_findings
        + cookie_findings
        + https_findings
    )

    score = 100
    severity_counts = {
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }

    for finding in all_findings:

        # Existing headers are not security findings
        if finding.get("status") == "present":
            continue

        severity = finding.get("severity", "info")

        if severity in SEVERITY_WEIGHTS:
            score -= SEVERITY_WEIGHTS[severity]
            severity_counts[severity] += 1

    score = max(0, score)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "severity_counts": severity_counts
    }