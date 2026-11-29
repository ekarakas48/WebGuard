import asyncio
import ipaddress
import socket

import aiohttp
import httpx

from aiohttp.abc import AbstractResolver

from app.services.url_validator import (
    URLValidationError,
    is_public_ip,
)


class PublicIPResolver(AbstractResolver):
    """
    Only return validated public IP addresses
    to the HTTP connection layer.
    """

    async def resolve(
        self,
        host: str,
        port: int = 0,
        family: int = socket.AF_INET,
    ):
        loop = asyncio.get_running_loop()

        records = await loop.getaddrinfo(
            host,
            port,
            family=family,
            type=socket.SOCK_STREAM,
        )

        results = []
        addresses = set()

        for record in records:
            family_value, _, _, _, sockaddr = record
            address = sockaddr[0]

            addresses.add(address)

            if not is_public_ip(address):
                raise URLValidationError(
                    "Target DNS resolves to a non-public IP address."
                )

            results.append({
                "hostname": host,
                "host": address,
                "port": port,
                "family": family_value,
                "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            })

        if not addresses:
            raise URLValidationError(
                "No IP addresses found for the target."
            )

        return results

    async def close(self):
        pass


async def fetch_external_https(url: str) -> httpx.Response:
    """
    Make one HTTPS request to an authorized external target.

    DNS resolution is checked before connections are made.
    Automatic redirects and environment proxies are disabled.
    """

    timeout = aiohttp.ClientTimeout(
        total=8,
        connect=5,
        sock_read=5,
    )

    connector = aiohttp.TCPConnector(
        resolver=PublicIPResolver(),
        use_dns_cache=False,
        ssl=True,
        limit=1,
        force_close=True,
    )

    async with aiohttp.ClientSession(
        connector=connector,
        timeout=timeout,
        trust_env=False,
        cookie_jar=aiohttp.DummyCookieJar(),
    ) as session:

        async with session.get(
            url,
            allow_redirects=False,
            headers={
                "User-Agent": "WebGuard/0.4",
                "Accept": "text/html,application/xhtml+xml",
            },
        ) as response:

            # Preserve repeated headers such as Set-Cookie.
            headers = list(response.headers.items())

            # We only need response headers.
            # Do not download the response body.
            request = httpx.Request("GET", url)

            return httpx.Response(
                status_code=response.status,
                headers=headers,
                request=request,
            )