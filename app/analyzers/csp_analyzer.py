def analyze_csp(csp_value: str) -> list:

    findings = []

    directives = {}

    for directive in csp_value.split(";"):

        parts = directive.strip().split()

        if not parts:
            continue

        name = parts[0].lower()
        values = [value.lower() for value in parts[1:]]

        if name not in directives:
            directives[name] = values

    script_sources = directives.get(
        "script-src",
        directives.get("default-src", [])
    )

    if "'unsafe-inline'" in script_sources:

        findings.append({
            "issue": "unsafe-inline",
            "severity": "high",
            "description": (
                "The CSP allows inline scripts, "
                "which may weaken protection against XSS."
            ),
            "recommendation": (
                "Avoid unsafe-inline. Use nonces or hashes "
                "for trusted inline scripts where appropriate."
            )
        })

    if "'unsafe-eval'" in script_sources:

        findings.append({
            "issue": "unsafe-eval",
            "severity": "high",
            "description": (
                "The CSP permits JavaScript evaluation "
                "from strings, increasing security risks."
            ),
            "recommendation": (
                "Remove unsafe-eval unless strictly required."
            )
        })

    if "*" in script_sources:

        findings.append({
            "issue": "Wildcard script source",
            "severity": "high",
            "description": (
                "The CSP allows scripts from unrestricted sources."
            ),
            "recommendation": (
                "Restrict script sources to trusted origins."
            )
        })

    if "object-src" not in directives:

        findings.append({
            "issue": "Missing object-src",
            "severity": "medium",
            "description": (
                "The CSP does not explicitly restrict "
                "object and embed resources."
            ),
            "recommendation": (
                "Consider setting object-src 'none'."
            )
        })

    return findings