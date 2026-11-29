import asyncio
import json
from pathlib import Path

from app.services.security_scanner import scan_website


OUTPUT_DIR = Path("results")
OUTPUT_DIR.mkdir(exist_ok=True)


def extract_issues(result):
    categories = [
        "header_findings",
        "csp_findings",
        "cookie_findings",
        "https_findings",
    ]

    issues = []

    for category in categories:
        for finding in result.get(category, []):

            if finding.get("status") == "present":
                continue

            issue = (
                finding.get("issue")
                or finding.get("header")
                or "Unknown finding"
            )

            issues.append({
                "category": category,
                "issue": issue,
                "severity": finding.get("severity", "info"),
                "description": finding.get("description", ""),
            })

    return issues


async def main():

    insecure = await scan_website(9)
    secure = await scan_website(10)

    insecure_issues = extract_issues(insecure)
    secure_issues = extract_issues(secure)

    report = {
        "comparison": "Insecure vs Restrictive Configuration",
        "insecure": {
            "scenario": 9,
            "score": insecure["security_score"]["score"],
            "grade": insecure["security_score"]["grade"],
            "findings_count": len(insecure_issues),
            "findings": insecure_issues,
        },
        "restrictive": {
            "scenario": 10,
            "score": secure["security_score"]["score"],
            "grade": secure["security_score"]["grade"],
            "findings_count": len(secure_issues),
            "findings": secure_issues,
        },
        "score_improvement": (
            secure["security_score"]["score"]
            - insecure["security_score"]["score"]
        ),
    }

    output_path = OUTPUT_DIR / "configuration_comparison.json"

    output_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print("\n=== WEBGUARD CONFIGURATION COMPARISON ===")

    print(
        f"Insecure configuration: "
        f"{report['insecure']['score']}/100 "
        f"(Grade {report['insecure']['grade']})"
    )

    print(
        f"Restrictive configuration: "
        f"{report['restrictive']['score']}/100 "
        f"(Grade {report['restrictive']['grade']})"
    )

    print(
        f"Score improvement: "
        f"{report['score_improvement']:+d}"
    )

    print(
        f"Insecure findings: "
        f"{len(insecure_issues)}"
    )

    print(
        f"Restrictive findings: "
        f"{len(secure_issues)}"
    )

    print(f"\nReport saved to: {output_path}")


if __name__ == "__main__":
    asyncio.run(main())