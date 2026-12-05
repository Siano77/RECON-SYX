"""Coarse public-IP metadata lookup; no device or person location inference."""
import ipaddress
import json
import tempfile
from datetime import datetime, timezone
from urllib.parse import quote

import aiohttp

MAX_RESPONSE_BYTES = 256 * 1024


def _write_report(report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix="_ip_info.json", prefix="recon_syx_", delete=False) as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        return handle.name


async def run_ip_info(ip):
    """Query freeipapi for a globally routable IP and return only coarse fields."""
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError) as exc:
        raise ValueError("Enter a valid globally routable public IP address.") from exc
    if not address.is_global:
        raise ValueError("Only globally routable public IP addresses are accepted.")
    address_text = str(address)
    report = {
        "target_ip": address_text,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": "Coarse public-IP network metadata only. No city, coordinates, postal code, or person/device-location framing is collected or reported.",
    }
    timeout = aiohttp.ClientTimeout(total=8, connect=4)
    try:
        async with aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": "ReconSyx-Passive-Audit/1.0"}) as session:
            async with session.get(f"https://free.freeipapi.com/api/v1/json/{quote(address_text, safe=':.')}", allow_redirects=False) as response:
                if response.status != 200:
                    raise OSError(f"IP information service returned HTTP {response.status}.")
                body = await response.content.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ValueError("Response exceeded the configured size limit.")
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Unexpected IP information response format.")
        report["network_metadata"] = {
            "country": data.get("countryName") or data.get("country") or None,
            "region": data.get("regionName") or data.get("region") or None,
            "asn": data.get("asn") or data.get("as") or None,
            "organization": data.get("asnOrganization") or data.get("org") or data.get("organization") or data.get("isp") or None,
            "proxy": data.get("isProxy") if isinstance(data.get("isProxy"), bool) else (data.get("is_proxy") if isinstance(data.get("is_proxy"), bool) else None),
        }
        for key, value in report["network_metadata"].items():
            if isinstance(value, str):
                report["network_metadata"][key] = value[:200]
    except Exception as exc:
        report["status"] = "unavailable"
        report["reason"] = type(exc).__name__
    return _write_report(report)
