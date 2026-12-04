# language: Python, file: paste_scraper.py, target: Python 3.10+
# *dependencies: aiohttp, asyncio, json, re, hashlib*
import asyncio
import aiohttp
import json
import sys
import re
import hashlib
from datetime import datetime, timezone
from urllib.parse import quote

# paste site configurations
PASTE_SITES = {
    "pastebin": {
        "search_url": "https://pastebin.com/api/api_post.php",
        "raw_url_template": "https://pastebin.com/raw/{id}",
        "requires_api_key": True,
        "rate_limit": 1  # requests per second
    },
    "dpaste": {
        "search_url": "https://dpaste.com/search?q={query}",
        "raw_url_template": "https://dpaste.com/{id}/plain",
        "requires_api_key": False,
        "rate_limit": 2
    },
    "hastebin": {
        "search_url": "https://www.toptal.com/robots.txt",  # hastebin has no public search
        "raw_url_template": "https://www.toptal.com/robots.txt",  # placeholder
        "requires_api_key": False,
        "rate_limit": 0  # disabled
    },
    "ghostbin": {
        "search_url": "https://ghostbin.com/search?q={query}",
        "raw_url_template": "https://ghostbin.com/{id}/raw",
        "requires_api_key": False,
        "rate_limit": 1
    },
    "paste.ee": {
        "search_url": "https://api.paste.ee/v1/pastes?query={query}",
        "raw_url_template": "https://paste.ee/r/{id}",
        "requires_api_key": True,
        "rate_limit": 2
    }
}

# high-fidelity secret patterns (same as github hunter)
SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "GitHub Token": re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "Slack Token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "Stripe Secret Key": re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "SendGrid API Key": re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b"),
    "Telegram Bot Token": re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"),
    "Generic API Key": re.compile(r"(?i)\b(?:api[_-]?key|apikey|secret|token|password)\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{16,})[\"']?"),
    "Database URL": re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb|redis)://[^\s:@/]+:[^\s@/]+@[^\s/]+"),
    "Private Key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
}

EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")


def redact(value: str) -> str:
    if len(value) > 12:
        return f"{value[:4]}…{value[-4:]}"
    return "***"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def extract_secrets(text: str) -> list:
    findings = []
    for name, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            if pattern.groups and pattern.groups > 0:
                value = match.group(1)
            else:
                value = match.group(0)
            
            if value and len(value) > 8:
                findings.append({
                    "type": name,
                    "redacted": redact(value),
                    "sha256": fingerprint(value)
                })
    return findings


def extract_emails(text: str, target_domain: str) -> list:
    emails = set()
    for match in EMAIL_PATTERN.finditer(text):
        email = match.group(0)
        if target_domain in email.lower():
            emails.add(email)
    return list(emails)


def extract_domains(text: str, target_domain: str) -> list:
    domains = set()
    for match in DOMAIN_PATTERN.finditer(text):
        domain = match.group(0).lower()
        if target_domain in domain or domain in target_domain:
            domains.add(domain)
    return list(domains)


class PasteScraper:
    def __init__(self, target, pastebin_api_key=None, paste_ee_api_key=None):
        self.target = target.lower()
        self.pastebin_api_key = pastebin_api_key
        self.paste_ee_api_key = paste_ee_api_key
        self.results = {
            "target": target,
            "searched_at": datetime.now(timezone.utc).isoformat(),
            "pastes_found": [],
            "secrets_extracted": [],
            "emails_found": [],
            "domains_referenced": []
        }
        self.semaphore = asyncio.Semaphore(5)
        self.rate_limits = {}

    async def rate_limit_wait(self, site_name: str):
        """enforces per-site rate limits"""
        site_config = PASTE_SITES.get(site_name, {})
        rate = site_config.get("rate_limit", 0)
        if rate == 0:
            return
        
        now = asyncio.get_event_loop().time()
        last_request = self.rate_limits.get(site_name, 0)
        wait_time = (1.0 / rate) - (now - last_request)
        
        if wait_time > 0:
            await asyncio.sleep(wait_time)
        
        self.rate_limits[site_name] = asyncio.get_event_loop().time()

    async def search_pastebin(self, session):
        """queries pastebin API for pastes containing target"""
        if not self.pastebin_api_key:
            print("[-] Pastebin API key not provided. Skipping Pastebin search.")
            return []

        await self.rate_limit_wait("pastebin")
        
        api_url = "https://pastebin.com/api/api_post.php"
        data = {
            "api_dev_key": self.pastebin_api_key,
            "api_option": "list",
            "api_results_limit": "50",
            "api_search": self.target
        }

        try:
            async with session.post(api_url, data=data, timeout=15) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    # parse XML response (simplified)
                    paste_ids = re.findall(r"<key>([^<]+)</key>", text)
                    print(f"[+] Pastebin: Found {len(paste_ids)} pastes")
                    return [{"site": "pastebin", "id": pid} for pid in paste_ids[:20]]  # limit to 20
                else:
                    print(f"[-] Pastebin API returned status {resp.status}")
                    return []
        except Exception as e:
            print(f"[-] Pastebin search failed: {e}")
            return []

    async def search_dpaste(self, session):
        """scrapes dpaste search results"""
        await self.rate_limit_wait("dpaste")
        
        search_url = f"https://dpaste.com/search?q={quote(self.target)}"
        try:
            async with session.get(search_url, timeout=15) as resp:
                if resp.status == 200:
                    html = await resp.text()
                    # extract paste IDs from search results
                    paste_ids = re.findall(r'href="/([A-Za-z0-9]+)"', html)
                    print(f"[+] Dpaste: Found {len(paste_ids)} pastes")
                    return [{"site": "dpaste", "id": pid} for pid in paste_ids[:20]]
                else:
                    return []
        except Exception as e:
            print(f"[-] Dpaste search failed: {e}")
            return []

    async def search_paste_ee(self, session):
        """queries paste.ee API"""
        if not self.paste_ee_api_key:
            print("[-] Paste.ee API key not provided. Skipping paste.ee search.")
            return []

        await self.rate_limit_wait("paste.ee")
        
        search_url = f"https://api.paste.ee/v1/pastes?query={quote(self.target)}"
        headers = {"X-Auth-Token": self.paste_ee_api_key}

        try:
            async with session.get(search_url, headers=headers, timeout=15) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    pastes = data.get("data", [])
                    print(f"[+] Paste.ee: Found {len(pastes)} pastes")
                    return [{"site": "paste.ee", "id": p.get("id")} for p in pastes[:20]]
                else:
                    return []
        except Exception as e:
            print(f"[-] Paste.ee search failed: {e}")
            return []

    async def fetch_paste_content(self, session, site: str, paste_id: str):
        """fetches raw content of a paste"""
        async with self.semaphore:
            site_config = PASTE_SITES.get(site, {})
            raw_template = site_config.get("raw_url_template", "")
            
            if not raw_template or "placeholder" in raw_template:
                return None

            raw_url = raw_template.format(id=paste_id)
            
            try:
                async with session.get(raw_url, timeout=10) as resp:
                    if resp.status == 200:
                        return await resp.text()
            except Exception:
                pass
            return None

    async def analyze_paste(self, session, site: str, paste_id: str):
        """fetches and analyzes a single paste for secrets and references"""
        content = await self.fetch_paste_content(session, site, paste_id)
        if not content:
            return None

        # check if target is actually mentioned
        if self.target not in content.lower():
            return None

        # extract findings
        secrets = extract_secrets(content)
        emails = extract_emails(content, self.target)
        domains = extract_domains(content, self.target)

        if not (secrets or emails or domains):
            return None

        raw_url = PASTE_SITES[site]["raw_url_template"].format(id=paste_id)
        
        return {
            "site": site,
            "paste_id": paste_id,
            "url": raw_url,
            "secrets": secrets,
            "emails": emails,
            "domains": domains,
            "content_length": len(content)
        }

    async def run(self):
        print(f"[*] Starting paste site recon for '{self.target}'...")
        
        timeout = aiohttp.ClientTimeout(total=60)
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }

        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            # phase 1: search all paste sites
            print("[*] Phase 1: Searching paste sites...")
            search_tasks = [
                self.search_pastebin(session),
                self.search_dpaste(session),
                self.search_paste_ee(session)
            ]
            search_results = await asyncio.gather(*search_tasks)
            
            all_pastes = []
            for result in search_results:
                all_pastes.extend(result)

            if not all_pastes:
                print("[-] No pastes found. Exiting.")
                return

            # phase 2: analyze found pastes
            print(f"[*] Phase 2: Analyzing {len(all_pastes)} pastes...")
            analysis_tasks = [
                self.analyze_paste(session, paste["site"], paste["id"])
                for paste in all_pastes
            ]
            analysis_results = await asyncio.gather(*analysis_tasks)

            # compile results
            for result in analysis_results:
                if result:
                    self.results["pastes_found"].append(result)
                    self.results["secrets_extracted"].extend(result["secrets"])
                    self.results["emails_found"].extend(result["emails"])
                    self.results["domains_referenced"].extend(result["domains"])

            # deduplicate
            self.results["emails_found"] = list(set(self.results["emails_found"]))
            self.results["domains_referenced"] = list(set(self.results["domains_referenced"]))

            # deduplicate secrets by fingerprint
            seen_fingerprints = set()
            unique_secrets = []
            for secret in self.results["secrets_extracted"]:
                if secret["sha256"] not in seen_fingerprints:
                    seen_fingerprints.add(secret["sha256"])
                    unique_secrets.append(secret)
            self.results["secrets_extracted"] = unique_secrets

            # output
            print(f"\n[*] Paste Recon Complete.")
            print(f"[+] Found {len(self.results['pastes_found'])} relevant pastes")
            print(f"[+] Extracted {len(self.results['secrets_extracted'])} unique secrets")
            print(f"[+] Found {len(self.results['emails_found'])} emails")
            print(f"[+] Referenced {len(self.results['domains_referenced'])} domains")

            safe_name = self.target.replace('.', '_').replace('@', '_at_')
            with open(f"{safe_name}_paste_recon.json", "w") as f:
                json.dump(self.results, f, indent=4)
            print(f"[+] Report saved to {safe_name}_paste_recon.json")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python paste_scraper.py <target_domain_or_keyword> [pastebin_api_key] [paste_ee_api_key]")
        sys.exit(1)
    
    target = sys.argv[1]
    pastebin_key = sys.argv[2] if len(sys.argv) > 2 else None
    paste_ee_key = sys.argv[3] if len(sys.argv) > 3 else None
    
    scraper = PasteScraper(target, pastebin_key, paste_ee_key)
    asyncio.run(scraper.run())
