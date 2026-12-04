# language: Python, file: peak_osint.py, target: Python 3.10+
# *dependencies: aiohttp, asyncio, re, json, socket, ssl, dnspython*
import asyncio
import aiohttp
import re
import json
import sys
import socket
import ssl
from urllib.parse import urlparse
import dns.resolver

SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Stripe Secret Key": re.compile(r"sk_live_[0-9a-zA-Z]{24}"),
    "GitHub PAT": re.compile(r"ghp_[0-9a-zA-Z]{36}"),
    "Slack Webhook": re.compile(r"https://hooks.slack.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}")
}

TAKEOVER_SIGNATURES = {
    "AWS S3": ["NoSuchBucket", "The specified bucket does not exist"],
    "GitHub Pages": ["There isn't a GitHub Pages site here", "For root URLs"],
    "Heroku": ["No such app", "no-such-app"],
    "Shopify": ["Sorry, this shop is currently unavailable"],
    "Zendesk": ["Help Center Closed", "this help center no longer exists"],
    "WordPress.com": ["Do you want to register", "couldn't find that site"],
    "Ghost": ["The thing you were looking for is no longer here"],
    "Surge.sh": ["project not found"],
    "Bitbucket": ["Repository not found"],
    "Tumblr": ["Whatever you were looking for doesn't currently exist"]
}

class ReconEngine:
    def __init__(self, domain):
        self.domain = domain
        self.results = {
            "historical_urls": [], "leaked_secrets": [], "tech_stack": {},
            "ip_geolocation": [], "website_info": {}, "subdomain_takeovers": []
        }
        self.semaphore = asyncio.Semaphore(20)
        self.subdomains = set()

    def get_ssl_cert(self, hostname):
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
                s.settimeout(5)
                s.connect((hostname, 443))
                cert = s.getpeercert()
                return {
                    "subject": dict(x[0] for x in cert["subject"]),
                    "issuer": dict(x[0] for x in cert["issuer"]),
                    "notBefore": cert["notBefore"], "notAfter": cert["notAfter"]
                }
        except Exception:
            return None

    async def extract_website_info(self, session):
        url = f"https://{self.domain}"
        try:
            async with session.get(url, timeout=15) as resp:
                if resp.status == 200:
                    html = await resp.text()
                    info = {}
                    desc_match = re.search(r'<meta\s+name=["\']description["\']\s+content=["\'](.*?)["\']', html, re.I)
                    if desc_match: info["description"] = desc_match.group(1)
                    info["emails"] = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', html)))
                    info["phones"] = list(set(re.findall(r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b', html)))
                    loop = asyncio.get_running_loop()
                    cert_info = await loop.run_in_executor(None, self.get_ssl_cert, self.domain)
                    if cert_info: info["ssl"] = cert_info
                    self.results["website_info"] = info
        except Exception:
            pass

    async def resolve_and_geolocate(self, session):
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(self.domain, None, family=socket.AF_INET)
            ips = list(set([info[4][0] for info in infos]))
            for ip in ips:
                geo_url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,lat,lon,isp,org,as,query"
                async with session.get(geo_url, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success":
                            self.results["ip_geolocation"].append({
                                "ip": data["query"], "isp": data.get("isp"), "org": data.get("org"),
                                "as": data.get("as"), "country": data.get("country"),
                                "region": data.get("regionName"), "city": data.get("city"),
                                "coordinates": f"{data.get('lat')}, {data.get('lon')}"
                            })
        except Exception:
            pass

    async def fetch_wayback_endpoints(self, session):
        url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.domain}/*&output=json&fl=original&filter=mimetype:application/javascript|application/json|text/html"
        try:
            async with session.get(url, timeout=30) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    endpoints = [item[0] for item in data[1:] if item[0].endswith(('.js', '.json', '.xml', '.config'))]
                    self.results["historical_urls"] = list(set(endpoints))
        except Exception:
            pass

    async def extract_subdomains_from_wayback(self, session):
        url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.domain}/*&output=json&fl=original"
        try:
            async with session.get(url, timeout=30) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data[1:]:
                        try:
                            parsed = urlparse(item[0])
                            if parsed.netloc.endswith(self.domain):
                                self.subdomains.add(parsed.netloc)
                        except Exception:
                            pass
        except Exception:
            pass

    async def check_takeover(self, session, subdomain):
        async with self.semaphore:
            try:
                answers = dns.resolver.resolve(subdomain, 'CNAME')
                cname = str(answers[0].target).rstrip('.')
            except Exception:
                return
            target_url = f"http://{subdomain}"
            try:
                async with session.get(target_url, timeout=10, allow_redirects=True) as resp:
                    body = await resp.text()
                    headers = str(resp.headers)
                    combined = (body + headers).lower()
                    for service, signatures in TAKEOVER_SIGNATURES.items():
                        for sig in signatures:
                            if sig.lower() in combined:
                                self.results["subdomain_takeovers"].append({
                                    "subdomain": subdomain, "cname": cname,
                                    "vulnerable_service": service, "matched_signature": sig
                                })
                                return
            except Exception:
                pass

    async def scan_for_secrets(self, session, url):
        async with self.semaphore:
            try:
                async with session.get(url, timeout=15) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for name, pattern in SECRET_PATTERNS.items():
                            matches = pattern.findall(text)
                            for match in set(matches):
                                self.results["leaked_secrets"].append({
                                    "type": name, "value": match, "source": url
                                })
            except Exception:
                pass

    async def fingerprint_tech(self, session, url):
        target_url = f"https://{url}" if not url.startswith('http') else url
        try:
            async with session.get(target_url, timeout=10, allow_redirects=True) as resp:
                headers = resp.headers
                tech = {}
                if 'Server' in headers: tech['Server'] = headers['Server']
                if 'X-Powered-By' in headers: tech['X-Powered-By'] = headers['X-Powered-By']
                if 'cf-ray' in headers: tech['CDN'] = 'Cloudflare'
                if 'x-amz-cf-id' in headers: tech['CDN'] = 'AWS CloudFront'
                if tech: self.results["tech_stack"][url] = tech
        except Exception:
            pass

    async def run(self):
        timeout = aiohttp.ClientTimeout(total=60)
        async with aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}) as session:
            await self.resolve_and_geolocate(session)
            await self.extract_website_info(session)
            await self.fetch_wayback_endpoints(session)
            await self.extract_subdomains_from_wayback(session)

            if self.subdomains:
                takeover_tasks = [self.check_takeover(session, sub) for sub in self.subdomains]
                await asyncio.gather(*takeover_tasks)

            if self.results["historical_urls"]:
                tasks = [self.scan_for_secrets(session, endpoint) for endpoint in self.results["historical_urls"]]
                await asyncio.gather(*tasks)

            tasks = []
            base_urls = [self.domain] + list(set([urlparse(u).netloc for u in self.results["historical_urls"][:10]]))
            for b_url in base_urls:
                tasks.append(self.fingerprint_tech(session, b_url))
            await asyncio.gather(*tasks)

            with open(f"{self.domain}_peak_recon.json", "w") as f:
                json.dump(self.results, f, indent=4)
            return f"{self.domain}_peak_recon.json"
