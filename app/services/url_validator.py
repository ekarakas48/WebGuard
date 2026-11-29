import os
import ipaddress

from urllib.parse import urlsplit


class URLValidationError(ValueError):
    pass


def get_allowed_hosts():
    """
    Return the explicitly authorized external domains.
    """

    raw_hosts = os.getenv("WEBGUARD_ALLOWED_HOSTS", "")

    return {
        host.strip().lower()
        for host in raw_hosts.split(",")
        if host.strip()
    }


def validate_target_url(url: str) -> str:
    """
    Validate URLs for the controlled local test environment.

    External scanning is disabled in this release.
    """

    from urllib.parse import urlsplit

    if not isinstance(url, str):
        raise URLValidationError("URL must be a string.")

    url = url.strip()

    if not url:
        raise URLValidationError("URL cannot be empty.")

    if len(url) > 2048:
        raise URLValidationError("URL is too long.")

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise URLValidationError("URL contains invalid characters.")

    try:
        parsed = urlsplit(url)
        port = parsed.port
        hostname = parsed.hostname

    except ValueError:
        raise URLValidationError("Invalid URL format.")

    if parsed.scheme not in ("http", "https"):
        raise URLValidationError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError(
            "URLs containing credentials are not allowed."
        )

    if parsed.fragment:
        raise URLValidationError(
            "URL fragments are not supported."
        )

    if (
        parsed.scheme == "http"
        and hostname == "127.0.0.1"
        and port == 8001
    ):
        return url

    raise URLValidationError(
        "External scanning is disabled in this release. "
        "Use the controlled local test server on port 8001."
    )