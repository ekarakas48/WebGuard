import os
import ipaddress
import re

from urllib.parse import urlsplit


class URLValidationError(ValueError):
    pass


LOCAL_TEST_HOST = "127.0.0.1"
LOCAL_TEST_PORT = 8001


def get_allowed_hosts():
    raw = os.getenv("WEBGUARD_ALLOWED_HOSTS", "")

    return {
        host.strip().lower().rstrip(".")
        for host in raw.split(",")
        if host.strip()
    }


def is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)

        # Avoid IPv4-mapped IPv6 address ambiguity.
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                return False

        return ip.is_global

    except ValueError:
        return False


def validate_target_url(url: str) -> str:

    if not isinstance(url, str):
        raise URLValidationError("URL must be a string.")

    url = url.strip()

    if not url:
        raise URLValidationError("URL cannot be empty.")

    if len(url) > 2048:
        raise URLValidationError("URL is too long.")

    if any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise URLValidationError(
            "URL contains invalid characters."
        )

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port

    except ValueError:
        raise URLValidationError("Invalid URL format.")

    if parsed.scheme not in ("http", "https"):
        raise URLValidationError(
            "Only HTTP and HTTPS are supported."
        )

    if not hostname:
        raise URLValidationError("Hostname is required.")

    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError(
            "Credentials in URLs are not allowed."
        )

    if parsed.fragment:
        raise URLValidationError(
            "URL fragments are not supported."
        )

    hostname = hostname.lower()

    # Controlled local test application
    if (
        parsed.scheme == "http"
        and parsed.netloc == "127.0.0.1:8001"
        and port == LOCAL_TEST_PORT
    ):
        return url

    # External targets must use HTTPS.
    if parsed.scheme != "https":
        raise URLValidationError(
            "External targets must use HTTPS."
        )

    if port not in (None, 443):
        raise URLValidationError(
            "Only HTTPS port 443 is supported."
        )

    # Direct IP addresses are not permitted.
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise URLValidationError(
            "Direct IP addresses are not allowed."
        )

    # Strict ASCII hostname syntax.
    domain_pattern = (
        r"(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}"
    )

    if not re.fullmatch(domain_pattern, hostname):
        raise URLValidationError(
            "Invalid external hostname."
        )

    if hostname not in get_allowed_hosts():
        raise URLValidationError(
            "Domain is not in the authorized target list."
        )

    return url