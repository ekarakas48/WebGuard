def analyze_cookies(set_cookie_headers: list[str]) -> list:
    findings = []

    for cookie_header in set_cookie_headers:

        # Split cookie attributes
        parts = [part.strip() for part in cookie_header.split(";")]

        if not parts or "=" not in parts[0]:
            continue

        # Extract cookie name
        cookie_name = parts[0].split("=", 1)[0].strip()

        if not cookie_name:
            continue

        # Extract attributes
        attributes = {}

        for part in parts[1:]:
            if "=" in part:
                key, value = part.split("=", 1)
                attributes[key.strip().lower()] = value.strip().lower()
            else:
                attributes[part.strip().lower()] = True

        # Determine whether the cookie may contain session data
        is_session = any(
            keyword in cookie_name.lower()
            for keyword in ["session", "auth", "token", "jwt"]
        )

        # Check Secure
        if "secure" not in attributes:
            findings.append({
                "cookie": cookie_name,
                "issue": "Missing Secure",
                "severity": "high" if is_session else "medium",
                "description": (
                    "The cookie is not restricted to secure HTTPS connections."
                ),
                "recommendation": (
                    "Add the Secure attribute, especially for sensitive cookies."
                )
            })

        # Check HttpOnly
        if "httponly" not in attributes:
            findings.append({
                "cookie": cookie_name,
                "issue": "Missing HttpOnly",
                "severity": "medium" if is_session else "info",
                "description": (
                    "The cookie may be accessible through JavaScript."
                ),
                "recommendation": (
                    "Use HttpOnly for session cookies that do not "
                    "require JavaScript access."
                )
            })

        # Check SameSite
        samesite = attributes.get("samesite")

        if samesite is None:
            findings.append({
                "cookie": cookie_name,
                "issue": "Missing SameSite",
                "severity": "low",
                "description": (
                    "The SameSite attribute is not explicitly configured."
                ),
                "recommendation": (
                    "Explicitly configure SameSite=Lax or Strict "
                    "where appropriate."
                )
            })

        elif samesite not in ["strict", "lax", "none"]:
            findings.append({
                "cookie": cookie_name,
                "issue": "Invalid SameSite",
                "severity": "medium",
                "description": "The cookie contains an invalid SameSite value.",
                "recommendation": (
                    "Use Strict, Lax, or None."
                )
            })

        elif samesite == "none" and "secure" not in attributes:
            findings.append({
                "cookie": cookie_name,
                "issue": "SameSite=None without Secure",
                "severity": "high",
                "description": (
                    "Cookies with SameSite=None must also use Secure "
                    "in modern browsers."
                ),
                "recommendation": (
                    "Add Secure when using SameSite=None."
                )
            })

    return findings