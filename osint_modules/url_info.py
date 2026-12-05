"""One bounded HTTPS GET to a public hostname with DNS pinning and title-only extraction."""
import asyncio
import html
import ipaddress
import json
import socket
import tempfile
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit

import aiohttp

MAX_BODY_BYTES = 256 * 1024
SELECTED_HEADERS = ("content-type", "server", "last-modified", "cache-control", "strict-transport-security", "x-content-type-options")


class _TitleParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and len("".join(self.parts)) < 1000:
            self.parts.append(data)


def _write_report(report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix="_url_info.json", prefix="recon_syx_", delete=False) as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        return handle.name


def _resolve_sync(domain):
    return socket.getaddrinfo(domain, 443, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)


async def _read_bounded(response):
    content, size = [], 0
    async for chunk in response.content.iter_chunked(16384):
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            take = len(chunk) - (size - MAX_BODY_BYTES)
            if take > 0:
                content.append(chunk[:take])
            return b"".join(content), True
        content.append(chunk)
    return b"".join(content), False


async def run_url_info(url):
    """Fetch one HTTPS resource, pinned to resolved public addresses, without following redirects."""
    if not isinstance(url, str) or len(url) > 4096:
        raise ValueError("Enter a valid HTTPS URL.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL authority or port is invalid.") from exc
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Only HTTPS URLs with a hostname are accepted.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not accepted.")
    if port not in (None, 443):
        raise ValueError("Only the standard HTTPS port 443 is accepted.")
    from .domain_audit import PinnedPublicResolver, normalize_domain
    domain = normalize_domain(parsed.hostname)
    request_url = urlunsplit(("https", domain, parsed.path or "/", parsed.query, ""))
    report = {
        "target_host": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": "Exactly one small HTTPS GET; only a validated domain and public A/AAAA addresses are used, redirects are disabled, and only the page title and selected response headers are returned. No crawling or probing.",
    }
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(asyncio.to_thread(_resolve_sync, domain), timeout=5)
        addresses = sorted({info[4][0] for info in infos if info[4]})
        if not addresses:
            raise OSError("No A/AAAA addresses were resolved.")
        if any(not ipaddress.ip_address(address.split("%", 1)[0]).is_global for address in addresses):
            raise ValueError("Refusing private or nonpublic DNS resolution.")
        resolver = PinnedPublicResolver(domain, addresses)
        connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False)
        timeout = aiohttp.ClientTimeout(total=10, connect=5)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers={"User-Agent": "ReconSyx-Public-Metadata-Audit/1.0"}) as session:
            async with session.get(request_url, allow_redirects=False) as response:
                body, truncated = await _read_bounded(response)
                encoding = response.charset or "utf-8"
                text = body.decode(encoding, errors="replace")
                parser = _TitleParser()
                parser.feed(text)
                title = html.unescape("".join(parser.parts)).strip()
                report["http"] = {
                    "status_code": response.status,
                    "headers": {name: response.headers.get(name)[:500] for name in SELECTED_HEADERS if response.headers.get(name)},
                    "page_title": title[:500] or None,
                    "body_truncated": truncated,
                    "redirect_not_followed": 300 <= response.status < 400,
                }
    except Exception as exc:
        report["status"] = "unavailable"
        report["reason"] = type(exc).__name__
    return _write_report(report)
