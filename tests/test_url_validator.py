import pytest

from app.services.url_validator import (
    validate_target_url,
    URLValidationError
)


def test_valid_local_target():
    url = "http://127.0.0.1:8001/scenario/2"

    assert validate_target_url(url) == url


def test_empty_url():
    with pytest.raises(URLValidationError):
        validate_target_url("")


def test_invalid_protocol():
    with pytest.raises(URLValidationError):
        validate_target_url("file:///etc/passwd")


def test_localhost_blocked():
    with pytest.raises(URLValidationError):
        validate_target_url("http://localhost:8000")


def test_other_local_port_blocked():
    with pytest.raises(URLValidationError):
        validate_target_url("http://127.0.0.1:5432")


def test_private_ip_blocked():
    with pytest.raises(URLValidationError):
        validate_target_url("http://192.168.1.1")


def test_unapproved_domain_blocked(monkeypatch):
    monkeypatch.delenv("WEBGUARD_ALLOWED_HOSTS", raising=False)

    with pytest.raises(URLValidationError):
        validate_target_url("https://example.com")


def test_external_domain_blocked_even_if_allowlisted(monkeypatch):

    monkeypatch.setenv(
        "WEBGUARD_ALLOWED_HOSTS",
        "example.com"
    )

    with pytest.raises(URLValidationError):
        validate_target_url("https://example.com")

def test_credentials_blocked(monkeypatch):
    monkeypatch.setenv(
        "WEBGUARD_ALLOWED_HOSTS",
        "example.com"
    )

    with pytest.raises(URLValidationError):
        validate_target_url(
            "https://user:password@example.com"
        )


def test_external_http_blocked(monkeypatch):
    monkeypatch.setenv(
        "WEBGUARD_ALLOWED_HOSTS",
        "example.com"
    )

    with pytest.raises(URLValidationError):
        validate_target_url("http://example.com")