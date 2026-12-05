"""Passive perimeter-service hints using only the normal public HTTP response headers."""
import json
import os
import tempfile

from .domain_audit import run_domain_audit


HEADER_SIGNATURES = {
    "Cloudflare": {"cf-ray", "cf-cache-status"},
    "AWS CloudFront": {"x-amz-cf-id"},
    "Imperva / Incapsula": {"x-iinfo"},
    "Sucuri": {"x-sucuri-id"},
    "Akamai": {"x-akamai-transformed"},
}


class WAFDetector:
    def __init__(self, domain):
        self.domain = domain
        self.results = {
            "target": domain,
            "method": "passive normal-response header inspection; no test payloads",
            "detected_services": [],
            "confidence": "low",
            "note": "Header fingerprints are hints, not proof of a WAF or security posture.",
        }

    async def run(self):
        audit_path = await run_domain_audit(self.domain)
        try:
            with open(audit_path, encoding="utf-8") as handle:
                audit = json.load(handle)
        finally:
            try:
                os.remove(audit_path)
            except OSError:
                pass

        self.results["target"] = audit.get("target", self.domain)
        tech_headers = set(
            key.lower() for key in audit.get("https", {}).get("technology_headers", {})
        )
        hits = []
        for service, signature_headers in HEADER_SIGNATURES.items():
            matches = sorted(tech_headers & signature_headers)
            if matches:
                hits.append({"service_hint": service, "matched_headers": matches})
        self.results["detected_services"] = hits
        if len(hits) >= 2:
            self.results["confidence"] = "medium"

        fd, path = tempfile.mkstemp(prefix="recon_syx_", suffix="_perimeter_hints.json")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(self.results, handle, indent=2)
        return path
