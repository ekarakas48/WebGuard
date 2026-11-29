#SECURITY_HEADERS içerisinde kontrol edeceğim güvenlik başlıklarını tanımladım.

SECURITY_HEADERS = {
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "severity": "high",
        "description": "Helps mitigate XSS and content injection risks.",
        "recommendation": "Define a restrictive Content-Security-Policy."
    },
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "severity": "medium",
        "description": "Enforces HTTPS for future connections.",
        "recommendation": "Enable HSTS with an appropriate max-age."
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "severity": "medium",
        "description": "Prevents MIME type sniffing.",
        "recommendation": "Set X-Content-Type-Options to nosniff."
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "severity": "low",
        "description": "Controls referrer information shared with other sites.",
        "recommendation": "Use a privacy-conscious Referrer-Policy."
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "severity": "low",
        "description": "Controls access to browser features.",
        "recommendation": "Restrict unnecessary browser capabilities."
    }
}


VALID_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url"
}

WEAK_REFERRER_POLICIES = {
    "unsafe-url",
    "no-referrer-when-downgrade"
}


def analyze_headers(headers: dict) -> list:
    findings = []

    normalized_headers = {
        key.lower(): value
        for key, value in headers.items()
    }

    for header_key, config in SECURITY_HEADERS.items():

        if header_key not in normalized_headers:
            findings.append({
                "header": config["name"],
                "status": "missing",
                "severity": config["severity"],
                "description": config["description"],
                "recommendation": config["recommendation"]
            })
            continue

        value = normalized_headers[header_key]
        normalized_value = value.strip().lower()

        # X-Content-Type-Options validation
        if header_key == "x-content-type-options":

            if normalized_value != "nosniff":
                findings.append({
                    "header": config["name"],
                    "status": "misconfigured",
                    "severity": "medium",
                    "value": value,
                    "description": "Invalid X-Content-Type-Options value.",
                    "recommendation": "Use X-Content-Type-Options: nosniff."
                })
                continue

        # Referrer-Policy validation
        if header_key == "referrer-policy":

            if normalized_value not in VALID_REFERRER_POLICIES:
                findings.append({
                    "header": config["name"],
                    "status": "misconfigured",
                    "severity": "low",
                    "value": value,
                    "description": "Unknown Referrer-Policy value.",
                    "recommendation": (
                        "Use a supported policy such as "
                        "strict-origin-when-cross-origin."
                    )
                })
                continue

            if normalized_value in WEAK_REFERRER_POLICIES:
                findings.append({
                    "header": config["name"],
                    "status": "weak",
                    "severity": "medium",
                    "value": value,
                    "description": (
                        "This Referrer-Policy may expose more "
                        "referrer information than necessary."
                    ),
                    "recommendation": (
                        "Consider strict-origin-when-cross-origin "
                        "or no-referrer."
                    )
                })
                continue

        # Permissions-Policy validation
        if header_key == "permissions-policy":

            if not normalized_value:
                findings.append({
                    "header": config["name"],
                    "status": "misconfigured",
                    "severity": "low",
                    "value": value,
                    "description": "Permissions-Policy is empty.",
                    "recommendation": (
                        "Explicitly configure restrictions "
                        "for unnecessary browser features."
                    )
                })
                continue

        findings.append({
            "header": config["name"],
            "status": "present",
            "value": value
        })

    return findings