"""Passive DNS/TLS/HTTP metadata audit for domains the operator is authorized to assess."""
import asyncio
import ipaddress
import json
import re
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import aiohttp
import dns.resolver
from aiohttp.abc import AbstractResolver


RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA")
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)
TECHNOLOGY_HEADERS = (
    "server",
    "x-powered-by",
    "cf-ray",
    "cf-cache-status",
    "x-amz-cf-id",
    "x-iinfo",
    "x-sucuri-id",
    "x-akamai-transformed",
)


def normalize_domain(value: str) -> str:
    value = value.strip()
    parsed = urlparse(value if "://" in value else f"//{value}")
    if parsed.username or parsed.password or parsed.port or parsed.path not in ("", "/"):
        raise ValueError("Send only a domain name, without credentials, port, or path.")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or len(host) > 253 or host == "localhost":
        raise ValueError("Enter a public domain name, such as example.com.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The domain name is not valid.") from exc
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a domain name, not an IP address.")
    labels = host.split(".")
    if len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Enter a valid public domain name, such as example.com.")
    return host


def _resolve_record(domain: str, record_type: str):
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=4)
        values = []
        for answer in answers:
            if record_type == "MX":
                values.append({"priority": answer.preference, "host": str(answer.exchange).rstrip(".")})
            elif record_type == "TXT":
                value = b"".join(answer.strings).decode("utf-8", errors="replace")
                values.append(value[:300])
            else:
                values.append(str(answer).rstrip("."))
        return values
    except Exception:
        return []


class PinnedPublicResolver(AbstractResolver):
    """Resolve only the audited hostname, and only to prevalidated public IPs."""

    def __init__(self, domain, addresses):
        self.domain = domain
        self.addresses = addresses

    async def resolve(self, host, port=0, family=socket.AF_INET):
        if host.lower().rstrip(".") != self.domain:
            raise OSError("Refusing to resolve a hostname outside the audit scope.")
        entries = []
        for address in self.addresses:
            ip = ipaddress.ip_address(address)
            address_family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
            if family not in (socket.AF_UNSPEC, address_family):
                continue
            entries.append({
                "hostname": host,
                "host": address,
                "port": port,
                "family": address_family,
                "proto": 0,
                "flags": 0,
            })
        if not entries:
            raise OSError("No public address is available for this domain.")
        return entries

    async def close(self):
        return None


def _certificate_metadata(domain, address):
    context = ssl.create_default_context()
    with socket.create_connection((address, 443), timeout=5) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
            cert = tls_socket.getpeercert()
            not_after = cert.get("notAfter")
            expires_at = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc) if not_after else None
            subject = {key: value for group in cert.get("subject", ()) for key, value in group}
            issuer = {key: value for group in cert.get("issuer", ()) for key, value in group}
            return {
                "subject_common_name": subject.get("commonName"),
                "issuer_organization": issuer.get("organizationName"),
                "not_before": cert.get("notBefore"),
                "not_after": not_after,
                "expires_at_utc": expires_at.isoformat() if expires_at else None,
                "days_until_expiry": (expires_at - datetime.now(timezone.utc)).days if expires_at else None,
            }


class DomainAudit:
    def __init__(self, domain):
        self.domain = normalize_domain(domain)
        self.results = {
            "target": self.domain,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "scope_note": "Public DNS, TLS, and response-header metadata only; no exploit or vulnerability probes.",
            "dns": {},
            "public_addresses": [],
            "tls": {},
            "https": {},
        }

    async def run(self):
        record_lists = await asyncio.gather(*(
            asyncio.to_thread(_resolve_record, self.domain, record_type)
            for record_type in RECORD_TYPES
        ))
        self.results["dns"] = dict(zip(RECORD_TYPES, record_lists))

        addresses = sorted(set(self.results["dns"].get("A", []) + self.results["dns"].get("AAAA", [])))
        public_addresses = []
        blocked_addresses = []
        for address in addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            (public_addresses if parsed.is_global else blocked_addresses).append(address)
        self.results["public_addresses"] = public_addresses
        if blocked_addresses:
            self.results["private_or_nonpublic_addresses_ignored"] = blocked_addresses

        if public_addresses:
            try:
                self.results["tls"] = await asyncio.to_thread(
                    _certificate_metadata, self.domain, public_addresses[0]
                )
            except Exception as exc:
                self.results["tls"] = {"status": "unavailable", "reason": type(exc).__name__}

            connector = aiohttp.TCPConnector(
                resolver=PinnedPublicResolver(self.domain, public_addresses),
                use_dns_cache=False,
            )
            timeout = aiohttp.ClientTimeout(total=8, connect=5)
            try:
                async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                    async with session.head(
                        f"https://{self.domain}/",
                        allow_redirects=False,
                        headers={"User-Agent": "ReconSyx-Public-Metadata-Audit/1.0"},
                    ) as response:
                        response_headers = {key.lower(): value[:500] for key, value in response.headers.items()}
                        self.results["https"] = {
                            "status_code": response.status,
                            "redirect_not_followed": response.headers.get("Location"),
                            "server": response.headers.get("Server"),
                            "technology_headers": {
                                name: response_headers[name]
                                for name in TECHNOLOGY_HEADERS
                                if name in response_headers
                            },
                            "security_headers": {
                                name: response_headers[name]
                                for name in SECURITY_HEADERS
                                if name in response_headers
                            },
                            "missing_security_headers": [
                                name for name in SECURITY_HEADERS if name not in response_headers
                            ],
                        }
            except Exception as exc:
                self.results["https"] = {"status": "unavailable", "reason": type(exc).__name__}
        else:
            self.results["tls"] = {"status": "skipped", "reason": "No public A/AAAA address was resolved."}
            self.results["https"] = {"status": "skipped", "reason": "No public A/AAAA address was resolved."}

        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="_domain_audit.json", prefix="recon_syx_", delete=False
        ) as handle:
            json.dump(self.results, handle, indent=2)
            return handle.name


async def run_domain_audit(domain: str) -> str:
    return await DomainAudit(domain).run()
