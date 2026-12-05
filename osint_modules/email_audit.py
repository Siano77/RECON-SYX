"""Email syntax, public mail-domain metadata, and limited public Gravatar profile checks."""
import asyncio
import hashlib
import json
import re
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

import aiohttp


def _validate_email(email):
    if not isinstance(email, str) or len(email) > 254 or any(ord(c) < 32 or ord(c) == 127 for c in email):
        raise ValueError("Enter a syntactically valid email address.")
    if email.count("@") != 1:
        raise ValueError("Enter a syntactically valid email address.")
    local, domain = email.rsplit("@", 1)
    if not local or len(local) > 64 or not domain:
        raise ValueError("Enter a syntactically valid email address.")
    # Accept a conservative RFC-style dot-atom local part; quoted local parts are intentionally refused.
    if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+", local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValueError("Enter a syntactically valid email address.")
    from .domain_audit import normalize_domain
    return normalize_domain(domain)


def _lookup(domain, record_type):
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    try:
        answers = resolver.resolve(domain, record_type, lifetime=4.0)
    except Exception as exc:
        return [], type(exc).__name__
    values = []
    for answer in answers:
        if record_type == "MX":
            values.append({"priority": int(answer.preference), "host": str(answer.exchange).rstrip(".")[:253]})
        else:
            value = b"".join(answer.strings).decode("utf-8", errors="replace")[:500]
            values.append(value)
    return values[:50], None


def _safe_public_url(value):
    if not isinstance(value, str) or len(value) > 1000:
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return None
    if any(ord(char) < 32 for char in value):
        return None
    return value


async def _lookup_gravatar(email):
    """Query Gravatar by the conventional MD5 email hash and return limited public fields."""
    email_hash = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    timeout = aiohttp.ClientTimeout(total=8, connect=4)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(
                f"https://www.gravatar.com/avatar/{email_hash}.json",
                allow_redirects=False,
            ) as response:
                if response.status == 404:
                    return {"checked": True, "exists": False}
                if response.status != 200:
                    return {"checked": True, "status": "unavailable", "reason": f"HTTP_{response.status}"}
                body = await response.content.read(256 * 1024 + 1)
                if len(body) > 256 * 1024:
                    return {"checked": True, "status": "unavailable", "reason": "response_too_large"}
        data = json.loads(body.decode("utf-8"))
        entries = data.get("entry", []) if isinstance(data, dict) else []
        if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
            return {"checked": True, "exists": False}
        entry = entries[0]
        display_name = entry.get("displayName")
        if not isinstance(display_name, str):
            display_name = None
        else:
            display_name = "".join(ch for ch in display_name if ch >= " " and ch != "\x7f")[:200]
        photos = []
        for photo in entry.get("photo", []) if isinstance(entry.get("photo", []), list) else []:
            if isinstance(photo, dict):
                safe_url = _safe_public_url(photo.get("value"))
                if safe_url and safe_url not in photos:
                    photos.append(safe_url)
            if len(photos) >= 5:
                break
        return {
            "checked": True,
            "exists": True,
            "display_name": display_name,
            "profile_url": _safe_public_url(entry.get("profileUrl")),
            "photos": photos,
            "location_and_linked_emails": "Omitted by design.",
        }
    except Exception as exc:
        return {"checked": True, "status": "unavailable", "reason": type(exc).__name__}


def _write_report(report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix="_email_audit.json", prefix="recon_syx_", delete=False) as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        return handle.name


async def run_email_audit(email):
    """Inspect mail-domain DNS and check for limited public Gravatar profile metadata."""
    domain = _validate_email(email)
    mx, mx_error = await asyncio.to_thread(_lookup, domain, "MX")
    txt, spf_error = await asyncio.to_thread(_lookup, domain, "TXT")
    dmarc_txt, dmarc_error = await asyncio.to_thread(_lookup, f"_dmarc.{domain}", "TXT")
    gravatar = await _lookup_gravatar(email)
    report = {
        "target_domain": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": "Email syntax, public MX/SPF/DMARC DNS, and a Gravatar lookup using the email's MD5 hash. The full email address is not stored. If a public Gravatar profile exists, only its display name, profile URL, and photo links are returned; location and linked emails are omitted. No breach, account-access, or private-data lookup is performed.",
        "email_syntax_valid": True,
        "mx": {"records": mx, **({"status": "unavailable", "reason": mx_error} if mx_error else {})},
        "spf": {"records": [value for value in txt if value.lower().startswith("v=spf1")], **({"status": "unavailable", "reason": spf_error} if spf_error else {})},
        "dmarc": {"records": [value for value in dmarc_txt if value.lower().startswith("v=dmarc1")], **({"status": "unavailable", "reason": dmarc_error} if dmarc_error else {})},
        "gravatar": gravatar,
    }
    return _write_report(report)
