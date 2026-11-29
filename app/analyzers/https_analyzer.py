from urllib.parse import urlparse


def analyze_https(url: str, headers: dict) -> list:
    findings = []

    parsed_url = urlparse(url)
    is_https = parsed_url.scheme.lower() == "https"

    if not is_https:
        findings.append({
            "issue": "HTTPS not enabled",
            "severity": "high",
            "description": (
                "The analyzed URL uses HTTP instead of HTTPS."
            ),
            "recommendation": (
                "Enable HTTPS using a valid TLS certificate."
            )
        })

        # HSTS is meaningful only over HTTPS.
        return findings

    normalized_headers = {
        key.lower(): value
        for key, value in headers.items()
    }

    hsts_value = normalized_headers.get("strict-transport-security")

    if not hsts_value:
        findings.append({
            "issue": "Missing HSTS",
            "severity": "medium",
            "description": (
                "The HTTPS response does not include "
                "Strict-Transport-Security."
            ),
            "recommendation": (
                "Configure HSTS with an appropriate max-age."
            )
        })

        return findings

    directives = {}

    for directive in hsts_value.split(";"):
        parts = directive.strip().split("=", 1)
        name = parts[0].strip().lower()

        if len(parts) == 2:
            directives[name] = parts[1].strip()
        else:
            directives[name] = True

    max_age = directives.get("max-age")

    if max_age is None:
        findings.append({
            "issue": "Missing HSTS max-age",
            "severity": "medium",
            "description": "The HSTS header has no max-age directive.",
            "recommendation": (
                "Set a positive max-age value."
            )
        })

    else:
        try:
            max_age_int = int(max_age)

            if max_age_int <= 0:
                findings.append({
                    "issue": "HSTS disabled",
                    "severity": "high",
                    "description": (
                        "HSTS max-age is zero or negative."
                    ),
                    "recommendation": (
                        "Use a positive max-age value."
                    )
                })

            elif max_age_int < 31536000:
                findings.append({
                    "issue": "Short HSTS max-age",
                    "severity": "low",
                    "description": (
                        "The configured HSTS duration is below one year."
                    ),
                    "recommendation": (
                        "Consider increasing max-age after testing "
                        "HTTPS compatibility."
                    )
                })

        except ValueError:
            findings.append({
                "issue": "Invalid HSTS max-age",
                "severity": "medium",
                "description": (
                    "The HSTS max-age value is not a valid integer."
                ),
                "recommendation": (
                    "Set max-age to a valid non-negative integer."
                )
            })

    return findings