import csv
import json
from pathlib import Path

from fastapi.testclient import TestClient

from test_targets.vulnerable_app import app

from app.analyzers.header_analyzer import analyze_headers
from app.analyzers.csp_analyzer import analyze_csp
from app.analyzers.cookie_analyzer import analyze_cookies


client = TestClient(app)

OUTPUT_DIR = Path("results")
OUTPUT_DIR.mkdir(exist_ok=True)


# Expected findings based on intentionally configured scenarios.
# These are defined independently of analyzer output.

EXPECTED = {
    1: {"Content-Security-Policy"},
    2: {"unsafe-inline"},
    3: {"unsafe-eval"},
    4: {"Wildcard script source"},
    5: {"X-Content-Type-Options"},
    6: {"Missing Secure"},
    7: {"Missing HttpOnly"},
    8: {"Missing Secure", "SameSite=None without Secure"},
    9: {
        "unsafe-inline",
        "unsafe-eval",
        "Missing base-uri",
        "Referrer-Policy",
        "Missing Secure",
        "Missing HttpOnly",
        "SameSite=None without Secure",
    },
    10: set(),
}


def detect_issues(response):
    detected = set()

    # HTTP security headers
    header_findings = analyze_headers(dict(response.headers))

    for finding in header_findings:
        if finding["status"] == "missing":
            # HSTS is evaluated separately on HTTPS targets.
            if finding["header"] != "Strict-Transport-Security":
                detected.add(finding["header"])

    # CSP configuration
    csp_value = response.headers.get("content-security-policy")

    if csp_value:
        csp_findings = analyze_csp(csp_value)

        for finding in csp_findings:
            detected.add(finding["issue"])

    # Cookie security
    cookie_headers = response.headers.get_list("set-cookie")

    cookie_findings = analyze_cookies(cookie_headers)

    for finding in cookie_findings:
        detected.add(finding["issue"])

    return detected


def calculate_metrics(tp, fp, fn):
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def evaluate():
    results = []

    total_tp = 0
    total_fp = 0
    total_fn = 0

    for scenario_id, expected in EXPECTED.items():

        response = client.get(f"/scenario/{scenario_id}")
        response.raise_for_status()

        detected = detect_issues(response)

        true_positives = expected & detected
        false_positives = detected - expected
        false_negatives = expected - detected

        tp = len(true_positives)
        fp = len(false_positives)
        fn = len(false_negatives)

        total_tp += tp
        total_fp += fp
        total_fn += fn

        results.append({
            "scenario": scenario_id,
            "expected": sorted(expected),
            "detected": sorted(detected),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "unexpected_issues": sorted(false_positives),
            "missed_issues": sorted(false_negatives),
            "exact_match": expected == detected,
        })

        print(
            f"Scenario {scenario_id}: "
            f"TP={tp}, FP={fp}, FN={fn}, "
            f"Exact Match={expected == detected}"
        )

    metrics = calculate_metrics(total_tp, total_fp, total_fn)

    summary = {
        "total_scenarios": len(EXPECTED),
        "exact_matches": sum(r["exact_match"] for r in results),
        "true_positives": total_tp,
        "false_positives": total_fp,
        "false_negatives": total_fn,
        **metrics,
        "results": results,
    }

    with open(OUTPUT_DIR / "evaluation.json", "w") as file:
        json.dump(summary, file, indent=4)

    with open(
        OUTPUT_DIR / "evaluation.csv",
        "w",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "Scenario",
            "TP",
            "FP",
            "FN",
            "Exact Match",
            "Expected",
            "Detected"
        ])

        for result in results:
            writer.writerow([
                result["scenario"],
                result["true_positives"],
                result["false_positives"],
                result["false_negatives"],
                result["exact_match"],
                "; ".join(result["expected"]),
                "; ".join(result["detected"])
            ])

    print("\n=== WEBGUARD EVALUATION RESULTS ===")
    print(f"Scenarios: {len(EXPECTED)}")
    print(f"Exact matches: {summary['exact_matches']}")
    print(f"True Positives: {total_tp}")
    print(f"False Positives: {total_fp}")
    print(f"False Negatives: {total_fn}")
    print(f"Precision: {metrics['precision']:.2%}")
    print(f"Recall: {metrics['recall']:.2%}")
    print(f"F1-score: {metrics['f1_score']:.2%}")


if __name__ == "__main__":
    evaluate()