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


def analyze_headers(headers: dict) -> list:
    findings = []

    normalized_headers = {
        key.lower(): value for key, value in headers.items()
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

        else:
            findings.append({
                "header": config["name"],
                "status": "present",
                "value": normalized_headers[header_key]
            })

    return findings