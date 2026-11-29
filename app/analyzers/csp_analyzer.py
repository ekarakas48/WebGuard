def analyze_csp(csp_value: str) -> list:
    findings = []
    directives = {}

    # Step 1: Parse CSP directives
    for directive in csp_value.split(";"):
        parts = directive.strip().split()

        if not parts:
            continue

        name = parts[0].lower()
        values = [value.lower() for value in parts[1:]]

        # CSP ignores duplicate directives after the first occurrence
        if name not in directives:
            directives[name] = values

    # Step 2: Check whether script restrictions exist
    if "script-src" in directives:
        script_sources = directives["script-src"]
    elif "default-src" in directives:
        script_sources = directives["default-src"]
    else:
        script_sources = []

        findings.append({
            "issue": "Missing script restrictions",
            "severity": "high",
            "description": (
                "Neither script-src nor default-src is defined. "
                "Script sources are not restricted by these directives."
            ),
            "recommendation": (
                "Define a restrictive script-src directive."
            )
        })

    # Step 3: Detect nonce or hash expressions
    has_nonce_or_hash = any(
        source.startswith((
            "'nonce-",
            "'sha256-",
            "'sha384-",
            "'sha512-"
        ))
        for source in script_sources
    )

    # Step 4: Check unsafe-inline
    if "'unsafe-inline'" in script_sources:
        if not has_nonce_or_hash:
            findings.append({
                "issue": "unsafe-inline",
                "severity": "high",
                "description": (
                    "Inline JavaScript may be allowed, "
                    "weakening protection against XSS."
                ),
                "recommendation": (
                    "Remove unsafe-inline and use nonces "
                    "or hashes where appropriate."
                )
            })

    # Step 5: Check unsafe-eval
    if "'unsafe-eval'" in script_sources:
        findings.append({
            "issue": "unsafe-eval",
            "severity": "high",
            "description": (
                "JavaScript evaluation from strings is allowed."
            ),
            "recommendation": (
                "Remove unsafe-eval unless strictly necessary."
            )
        })

    # Step 6: Check wildcard script sources
    if "*" in script_sources:
        findings.append({
            "issue": "Wildcard script source",
            "severity": "high",
            "description": (
                "The script source policy contains an unrestricted wildcard."
            ),
            "recommendation": (
                "Restrict script loading to trusted sources."
            )
        })

    # Step 7: Check object-src and its fallback
    if "object-src" in directives:
        object_sources = directives["object-src"]
    elif "default-src" in directives:
        object_sources = directives["default-src"]
    else:
        object_sources = []

        findings.append({
            "issue": "Missing object restrictions",
            "severity": "medium",
            "description": (
                "Neither object-src nor default-src is defined."
            ),
            "recommendation": (
                "Set object-src 'none'."
            )
        })

    if "*" in object_sources:
        findings.append({
            "issue": "Wildcard object source",
            "severity": "medium",
            "description": (
                "Object resources are allowed from unrestricted sources."
            ),
            "recommendation": (
                "Use object-src 'none' where possible."
            )
        })

    # Step 8: Check base-uri
    if "base-uri" not in directives:
        findings.append({
            "issue": "Missing base-uri",
            "severity": "low",
            "description": (
                "The CSP does not restrict the document base URL."
            ),
            "recommendation": (
                "Consider setting base-uri 'self' or 'none'."
            )
        })

    return findings