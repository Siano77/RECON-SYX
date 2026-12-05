"""Aggregate passive domain-audit, CT, and RDAP metadata without active discovery checks."""
import asyncio
import json
import os
import tempfile
from datetime import datetime, timezone


def _write_report(report):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix="_peak_passive.json", prefix="recon_syx_", delete=False) as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        return handle.name


def _load_intermediate(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


async def _collect(module_function, domain):
    path = None
    try:
        path = await module_function(domain)
        return await asyncio.to_thread(_load_intermediate, path)
    except Exception as exc:
        return {"status": "unavailable", "reason": type(exc).__name__}
    finally:
        if path:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass


async def run_peak_passive(domain):
    """Combine current domain audit, passive CT, and RDAP reports; delete intermediate files."""
    from .domain_audit import normalize_domain, run_domain_audit
    from .ct_lookup import run_ct_lookup
    from .rdap_lookup import run_rdap_lookup

    domain = normalize_domain(domain)
    # domain_audit is the project's existing limited DNS/TLS/HTTPS-metadata check.
    domain_audit, ct, rdap = await asyncio.gather(
        _collect(run_domain_audit, domain),
        _collect(run_ct_lookup, domain),
        _collect(run_rdap_lookup, domain),
    )
    report = {
        "target_domain": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": "Passive aggregate of the existing domain audit, Certificate Transparency records, and RDAP registration metadata only. No takeover tests, secret extraction, historical endpoint fetching, or active port/vulnerability probes. The existing domain audit performs DNS lookup and limited HTTPS TLS/HEAD metadata retrieval.",
        "domain_audit": domain_audit,
        "certificate_transparency": ct,
        "rdap": rdap,
    }
    return _write_report(report)
