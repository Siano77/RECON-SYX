"""Audit one user-supplied, authorized public paste URL; never perform keyword/leak searches."""
import hashlib
import json
import re
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlparse

import aiohttp


SECRET_PATTERNS = {
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "Slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "Stripe live key": re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "SendGrid key": re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b"),
    "Telegram bot token": re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"),
    "Private key header": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "Database URL with credentials": re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb|redis)://[^\s:@/]+:[^\s@/]+@[^\s/]+"
    ),
}
MAX_CONTENT_BYTES = 1_000_000


def normalize_paste_url(value: str):
    parsed = urlparse(value.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Use an HTTPS URL for a paste you own or are authorized to audit.")
    host = parsed.hostname.lower().rstrip(".")
    path = parsed.path.strip("/")

    if host in {"pastebin.com", "www.pastebin.com"}:
        paste_id = path.removeprefix("raw/")
        if not re.fullmatch(r"[A-Za-z0-9]+", paste_id):
            raise ValueError("Pastebin URL should look like https://pastebin.com/PASTE_ID.")
        return "https://pastebin.com/raw/" + paste_id

    if host in {"dpaste.com", "www.dpaste.com"}:
        paste_id = path.split("/", 1)[0]
        if not re.fullmatch(r"[A-Za-z0-9-]+", paste_id):
            raise ValueError("dpaste URL should look like https://dpaste.com/PASTE_ID.")
        return f"https://dpaste.com/{paste_id}/plain"

    if host in {"paste.ee", "www.paste.ee"}:
        parts = path.split("/")
        paste_id = parts[-1] if len(parts) > 1 and parts[-2] in {"r", "p"} else ""
        if not re.fullmatch(r"[A-Za-z0-9]+", paste_id):
            raise ValueError("paste.ee URL should look like https://paste.ee/r/PASTE_ID.")
        return f"https://paste.ee/r/{paste_id}"

    raise ValueError("Supported paste hosts: pastebin.com, dpaste.com, and paste.ee.")


def redact(value: str) -> str:
    if len(value) > 12:
        return value[:4] + "…" + value[-4:]
    return "***"


class PasteScraper:
    def __init__(self, target, pastebin_api_key=None, paste_ee_api_key=None):
        # Legacy optional key arguments are ignored; this workflow does not search providers.
        self.raw_url = target
        self.url = normalize_paste_url(target)
        self.results = {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "url": self.url,
            "scope_note": "Single user-supplied paste URL; only redacted indicators are reported.",
            "fetch_status": "not_checked",
            "content_bytes": 0,
            "lines": 0,
            "findings": [],
            "error": None,
        }

    def inspect_text(self, content: str):
        seen = set()
        for finding_type, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(content):
                value = match.group(0)
                fingerprint = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()
                key = (finding_type, fingerprint)
                if key in seen:
                    continue
                seen.add(key)
                self.results["findings"].append({
                    "type": finding_type,
                    "redacted_sample": redact(value),
                    "sha256": fingerprint,
                })

    async def run(self):
        timeout = aiohttp.ClientTimeout(total=15, connect=5)
        headers = {"User-Agent": "ReconSyx-Authorized-Paste-Audit/1.0"}
        try:
            async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
                async with session.get(self.url, allow_redirects=False) as response:
                    self.results["fetch_status"] = response.status
                    if response.status != 200:
                        self.results["error"] = "Paste could not be fetched; redirects are not followed."
                    else:
                        body = await response.content.read(MAX_CONTENT_BYTES + 1)
                        if len(body) > MAX_CONTENT_BYTES:
                            self.results["error"] = "Paste exceeds the 1 MB audit limit."
                        else:
                            text = body.decode(response.charset or "utf-8", errors="replace")
                            self.results["content_bytes"] = len(body)
                            self.results["lines"] = len(text.splitlines())
                            self.inspect_text(text)
        except Exception as exc:
            self.results["fetch_status"] = "error"
            self.results["error"] = type(exc).__name__

        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="_paste_audit.json", prefix="recon_syx_", delete=False
        ) as handle:
            json.dump(self.results, handle, indent=2)
            return handle.name
