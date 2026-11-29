import csv
import json
from pathlib import Path


MOZILLA_DIR = Path("results/mozilla")
OUTPUT = Path("results/mozilla_comparison.csv")


def main():
    rows = []

    for scenario_id in range(1, 11):
        path = MOZILLA_DIR / f"scenario_{scenario_id}.json"

        if not path.exists():
            print(f"Missing result: Scenario {scenario_id}")
            continue

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"Could not read Scenario {scenario_id}: {exc}")
            continue

        scan = data.get("scan", {})
        tests = data.get("tests", {})

        if scan.get("error") or not tests:
            print(f"Invalid scan result: Scenario {scenario_id}")
            continue

        failed_tests = [
            name
            for name, result in tests.items()
            if result.get("pass") is False
        ]

        row = {
            "scenario": scenario_id,
            "mozilla_score": scan.get("score"),
            "mozilla_grade": scan.get("grade"),
            "tests_passed": scan.get("testsPassed"),
            "tests_failed": scan.get("testsFailed"),
            "csp_result": tests.get(
                "content-security-policy", {}
            ).get("result", ""),
            "cookie_result": tests.get(
                "cookies", {}
            ).get("result", ""),
            "failed_tests": "; ".join(failed_tests),
        }

        rows.append(row)

    if not rows:
        raise SystemExit("No valid Mozilla results found.")

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(rows)

    print("\n=== MOZILLA OBSERVATORY RESULTS ===\n")

    for row in rows:
        print(
            f"Scenario {row['scenario']}: "
            f"Score={row['mozilla_score']}, "
            f"Grade={row['mozilla_grade']}, "
            f"Passed={row['tests_passed']}, "
            f"Failed={row['tests_failed']}"
        )

        print(f"  CSP: {row['csp_result']}")
        print(f"  Cookies: {row['cookie_result']}")

    print(f"\nScenarios analyzed: {len(rows)}/10")
    print(f"Results saved to: {OUTPUT}")


if __name__ == "__main__":
    main()