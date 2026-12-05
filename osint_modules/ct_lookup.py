"""Bounded passive Certificate Transparency lookup via crt.sh; no target probing."""
import asyncio
import json
import tempfile
from datetime import datetime, timezone

import aiohttp

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_NAMES = 1000
MAX_REPORT_BYTES = 256 * 1024


def _write_report(report):
    payload = json.dumps(report, ensure_ascii=False, indent=2)
    while len(payload.encode("utf-8")) > MAX_REPORT_BYTES and report.get("names"):
        report["names"] = report["names"][: max(1, len(report["names"]) // 2)]
        report["truncated"] = True
        payload = json.dumps(report, ensure_ascii=False, indent=2)
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("CT report exceeds the configured output size limit.")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix="_ct_lookup.json", prefix="recon_syx_", delete=False) as handle:
        handle.write(payload)
        return handle.name


async def _read_limited(response, limit):
    chunks, size = [], 0
    async for chunk in response.content.iter_chunked(16384):
        size += len(chunk)
        if size > limit:
            raise ValueError("Response exceeded the configured size limit.")
        chunks.append(chunk)
    return b"".join(chunks)


async def run_ct_lookup(domain):
    """Return in-scope certificate names from the passive CT log search."""
    from .domain_audit import normalize_domain
    domain = normalize_domain(domain)
    report = {
        "target_domain": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": "Passive Certificate Transparency records only; names are restricted to the target and its subdomains. No scans, DNS probing, or connection attempts to discovered hosts.",
        "names": [],
    }
    timeout = aiohttp.ClientTimeout(total=12, connect=5)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for attempt in range(2):
                async with session.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, allow_redirects=False) as response:
                    if response.status == 200:
                        raw = await _read_limited(response, MAX_RESPONSE_BYTES)
                        break
                    if response.status in {429, 500, 502, 503, 504} and attempt == 0:
                        await asyncio.sleep(0.75)
                        continue
                    raise OSError(f"CT service returned HTTP {response.status}.")
        entries = json.loads(raw.decode("utf-8"))
        if not isinstance(entries, list):
            raise ValueError("Unexpected CT response format.")
        names = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name_value = entry.get("name_value", "")
            if not isinstance(name_value, str):
                continue
            for candidate in name_value.splitlines():
                candidate = candidate.strip().rstrip(".")
                if candidate.startswith("*."):
                    candidate = candidate[2:]
                try:
                    from .domain_audit import normalize_domain
                    normalized = normalize_domain(candidate)
                except (ValueError, AttributeError):
                    continue
                if normalized == domain or normalized.endswith("." + domain):
                    names.add(normalized)
                if len(names) >= MAX_NAMES:
                    break
            if len(names) >= MAX_NAMES:
                break
        report["names"] = sorted(names)
        report["truncated"] = len(names) >= MAX_NAMES or len(entries) >= MAX_NAMES
    except Exception as exc:
        report["status"] = "unavailable"
        report["reason"] = (str(exc) or type(exc).__name__)[:160]
    return _write_report(report)
