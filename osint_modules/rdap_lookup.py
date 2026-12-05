"""Safe, bounded RDAP lookup using the IANA DNS RDAP bootstrap registry."""
import json
import tempfile
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import aiohttp

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
MAX_BOOTSTRAP_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024


def _write_report(report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix="_rdap_lookup.json", prefix="recon_syx_", delete=False) as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        return handle.name


async def _read_limited(response, limit):
    chunks, size = [], 0
    async for chunk in response.content.iter_chunked(16384):
        size += len(chunk)
        if size > limit:
            raise ValueError("Response exceeded the configured size limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def _authoritative_base(bootstrap, tld):
    for service in bootstrap.get("services", []):
        if not isinstance(service, list) or len(service) != 2:
            continue
        tlds, urls = service
        if tld not in tlds:
            continue
        for base in urls:
            parsed = urlparse(base)
            if parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password and parsed.port in (None, 443):
                return base.rstrip("/")
    raise LookupError("No HTTPS RDAP base was listed for this TLD.")


def _extract_safe(data):
    dates = {}
    for event in data.get("events", []) if isinstance(data.get("events", []), list) else []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        key = {"registration": "registration_date", "registered": "registration_date", "creation": "registration_date", "expiration": "expiration_date", "expiry": "expiration_date", "last changed": "last_changed_date", "last update of rdap database": "last_updated_date"}.get(action)
        value = event.get("eventDate")
        if key and isinstance(value, str) and len(value) <= 64:
            dates.setdefault(key, value)
    registrar = None
    entities = data.get("entities", []) if isinstance(data.get("entities", []), list) else []
    for entity in entities:
        if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
            continue
        for item in entity.get("vcardArray", [None, []])[1] if isinstance(entity.get("vcardArray"), list) and len(entity["vcardArray"]) > 1 else []:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and isinstance(item[3], str):
                registrar = item[3][:200]
                break
        if registrar:
            break
    nameservers = []
    for server in data.get("nameservers", []) if isinstance(data.get("nameservers", []), list) else []:
        if isinstance(server, dict):
            name = server.get("ldhName") or server.get("unicodeName")
            if isinstance(name, str):
                nameservers.append(name.rstrip(".").lower()[:253])
        if len(nameservers) >= 50:
            break
    secure_dns = data.get("secureDNS")
    dnssec = secure_dns.get("delegationSigned") if isinstance(secure_dns, dict) and isinstance(secure_dns.get("delegationSigned"), bool) else None
    return {
        **dates,
        "registrar_name": registrar,
        "status": [str(value)[:100] for value in data.get("status", [])[:50] if isinstance(value, (str, int))] if isinstance(data.get("status", []), list) else [],
        "nameservers": sorted(set(nameservers)),
        "dnssec_delegation_signed": dnssec,
        "registrant_contacts": "Omitted by design.",
    }


async def run_rdap_lookup(domain):
    """Resolve the TLD's HTTPS RDAP authority and return selected safe domain fields."""
    from .domain_audit import normalize_domain
    domain = normalize_domain(domain)
    report = {
        "target_domain": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": "Read-only RDAP registration metadata via IANA DNS bootstrap. Only registration dates, registrar name, status, nameservers, and DNSSEC are returned; registrant postal, email, and phone contacts are omitted.",
    }
    timeout = aiohttp.ClientTimeout(total=15, connect=5)
    try:
        async with aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": "ReconSyx-Passive-Audit/1.0"}) as session:
            async with session.get(BOOTSTRAP_URL, allow_redirects=False) as response:
                if response.status != 200:
                    raise OSError(f"IANA bootstrap returned HTTP {response.status}.")
                bootstrap = json.loads((await _read_limited(response, MAX_BOOTSTRAP_BYTES)).decode("utf-8"))
            base = _authoritative_base(bootstrap, domain.rsplit(".", 1)[-1])
            url = f"{base}/domain/{quote(domain, safe='.-')}"
            async with session.get(url, allow_redirects=False) as response:
                if response.status != 200:
                    raise OSError(f"RDAP service returned HTTP {response.status}.")
                record = json.loads((await _read_limited(response, MAX_RESPONSE_BYTES)).decode("utf-8"))
        if not isinstance(record, dict):
            raise ValueError("Unexpected RDAP response format.")
        report["registration"] = _extract_safe(record)
    except Exception as exc:
        report["status"] = "unavailable"
        report["reason"] = type(exc).__name__
        report["registration"] = {"registrant_contacts": "Omitted by design."}
    return _write_report(report)
