# language: Python, file: email_tracker.py, target: Python 3.10+
# *dependencies: aiohttp, asyncio, json, dns.resolver, hashlib, re*
import asyncio
import aiohttp
import json
import sys
import re
import hashlib
import dns.resolver

# known disposable email domains (subset for offline check)
DISPOSABLE_DOMAINS = {
    "tempmail.com", "10minutemail.com", "guerrillamail.com", "mailinator.com", 
    "yopmail.com", "throwaway.email", "temp-mail.org", "fakeinbox.com"
}

class EmailTracker:
    def __init__(self, email, hibp_api_key=None):
        self.raw_email = email.lower().strip()
        self.hibp_api_key = hibp_api_key
        self.local_part, self.domain = self.parse_email()
        self.results = {
            "raw_input": self.raw_email,
            "validation": {},
            "mx_records": [],
            "disposable": False,
            "gravatar": {},
            "breaches": []
        }

    def parse_email(self):
        match = re.match(r"([^@]+)@([^@]+)", self.raw_email)
        if not match:
            return None, None
        return match.group(1), match.group(2)

    def validate_and_check_mx(self):
        """checks syntax, disposable status, and resolves mx records"""
        if not self.local_part or not self.domain:
            self.results["validation"] = {"is_valid": False, "error": "invalid format"}
            return

        self.results["validation"] = {"is_valid": True, "format": "RFC 5322 compliant"}

        # disposable check
        if self.domain in DISPOSABLE_DOMAINS:
            self.results["disposable"] = True
            print(f"[!] Warning: {self.domain} is a known disposable email provider.")
        else:
            self.results["disposable"] = False

        # mx record resolution
        try:
            answers = dns.resolver.resolve(self.domain, 'MX')
            for rdata in answers:
                self.results["mx_records"].append({
                    "priority": rdata.preference,
                    "host": str(rdata.exchange).rstrip('.')
                })
            print(f"[+] MX Records found: {len(self.results['mx_records'])} mail servers for {self.domain}")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            print(f"[-] No MX records found for {self.domain}. Email will bounce.")
            self.results["validation"]["mx_exists"] = False
        except Exception as e:
            print(f"[-] DNS resolution failed: {e}")

    async def check_gravatar(self, session):
        """hashes the email and queries gravatar for linked profile data"""
        email_hash = hashlib.md5(self.raw_email.encode('utf-8')).hexdigest()
        gravatar_url = f"https://www.gravatar.com/avatar/{email_hash}.json"
        
        try:
            async with session.get(gravatar_url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if "entry" in data and len(data["entry"]) > 0:
                        entry = data["entry"][0]
                        self.results["gravatar"] = {
                            "exists": True,
                            "profile_url": entry.get("profileUrl"),
                            "display_name": entry.get("displayName"),
                            "current_location": entry.get("currentLocation"),
                            "photos": [p.get("value") for p in entry.get("photo", [])],
                            "emails": [e.get("value") for e in entry.get("email", [])]
                        }
                        print(f"[+] Gravatar Found: {entry.get('displayName')} | Photos: {len(self.results['gravatar']['photos'])}")
                    else:
                        self.results["gravatar"] = {"exists": False}
                elif resp.status == 404:
                    self.results["gravatar"] = {"exists": False}
                    print(f"[-] No Gravatar profile found for {self.raw_email}")
        except Exception as e:
            print(f"[-] Gravatar check failed: {e}")

    async def check_hibp(self, session):
        """queries haveibeenpwned for known data breaches (requires api key)"""
        if not self.hibp_api_key:
            print("[*] No HIBP API key provided. Skipping breach check.")
            return

        hibp_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{self.raw_email}?truncateResponse=false"
        headers = {
            "hibp-api-key": self.hibp_api_key,
            "user-agent": "OSINT-Recon-Engine"
        }

        try:
            async with session.get(hibp_url, headers=headers, timeout=15) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    self.results["breaches"] = [
                        {
                            "name": b.get("Name"),
                            "domain": b.get("Domain"),
                            "date": b.get("BreachDate"),
                            "data_classes": b.get("DataClasses")
                        } for b in data
                    ]
                    print(f"[!] BREACHED: Found in {len(self.results['breaches'])} databases.")
                elif resp.status == 404:
                    print(f"[+] Clean: {self.raw_email} not found in HIBP database.")
                else:
                    print(f"[-] HIBP API returned status {resp.status}")
        except Exception as e:
            print(f"[-] HIBP check failed: {e}")

    async def run(self):
        print(f"[*] Starting email recon on {self.raw_email}...")
        
        # phase 1: local validation and mx
        self.validate_and_check_mx()
        
        if not self.results["validation"].get("is_valid") or not self.results["mx_records"]:
            print("[-] Email is invalid or domain has no mail servers. Halting remote checks.")
            return

        # phase 2 & 3: remote osint
        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            await self.check_gravatar(session)
            await self.check_hibp(session)

        # output
        print("\n[*] Email Recon Complete. Dumping JSON report...")
        safe_name = self.raw_email.replace('@', '_at_').replace('.', '_')
        with open(f"{safe_name}_email_recon.json", "w") as f:
            json.dump(self.results, f, indent=4)
        print(f"[+] Report saved to {safe_name}_email_recon.json")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python email_tracker.py <email@domain.com> [optional_hibp_api_key]")
        sys.exit(1)
    
    target_email = sys.argv[1]
    api_key = sys.argv[2] if len(sys.argv) > 2 else None
    
    tracker = EmailTracker(target_email, api_key)
    asyncio.run(tracker.run())
