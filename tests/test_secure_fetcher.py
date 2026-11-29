import socket

import pytest

from app.services.secure_fetcher import PublicIPResolver
from app.services.url_validator import (
    URLValidationError,
    is_public_ip,
)


@pytest.fixture
def anyio_backend():
    return "asyncio"


def test_private_ip_rejected():
    assert not is_public_ip("192.168.1.1")
    assert not is_public_ip("10.0.0.1")
    assert not is_public_ip("127.0.0.1")


def test_public_ip_accepted():
    assert is_public_ip("8.8.8.8")


def test_link_local_rejected():
    assert not is_public_ip("169.254.169.254")


def test_ipv6_local_rejected():
    assert not is_public_ip("::1")


@pytest.mark.anyio
async def test_resolver_rejects_private_ip(monkeypatch):

    async def fake_getaddrinfo(
        host,
        port,
        family=0,
        type=0
    ):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", port)
            )
        ]

    loop = __import__("asyncio").get_running_loop()

    monkeypatch.setattr(
        loop,
        "getaddrinfo",
        fake_getaddrinfo
    )

    resolver = PublicIPResolver()

    with pytest.raises(URLValidationError):
        await resolver.resolve(
            "example.com",
            443
        )


@pytest.mark.anyio
async def test_resolver_accepts_public_ip(monkeypatch):

    async def fake_getaddrinfo(
        host,
        port,
        family=0,
        type=0
    ):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", port)
            )
        ]

    loop = __import__("asyncio").get_running_loop()

    monkeypatch.setattr(
        loop,
        "getaddrinfo",
        fake_getaddrinfo
    )

    resolver = PublicIPResolver()

    result = await resolver.resolve(
        "example.com",
        443
    )

    assert result[0]["host"] == "8.8.8.8"