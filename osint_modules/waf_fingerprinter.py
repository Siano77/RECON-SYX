# language: Python, file: waf_fingerprinter.py, target: Python 3.10+
# *dependencies: aiohttp, asyncio, re, json*
import asyncio
import aiohttp
import re
import json
import sys
from urllib.parse import urlparse

# waf signatures: headers, cookies, and body fragments
WAF_SIGNATURES = {
    "Cloudflare": {
        "headers": [r"cf-ray", r"cf-cache-status", r"__cfduid"],
        "cookies": [r"__cfduid", r"__cflb"],
        "body": [r"cloudflare", r"attention required", r"cloudflare ray id"],
        "server": [r"cloudflare"]
    },
    "AWS WAF": {
        "headers": [r"x-aws-waf", r"x-amzn-requestid"],
        "cookies": [r"awselb", r"awsalb"],
        "body": [r"aws waf", r"access denied", r"blocked by aws waf"],
        "server": [r"awselb"]
    },
    "Imperva / Incapsula": {
        "headers": [r"x-iinfo", r"x-cdn", r"incap_ses"],
        "cookies": [r"incap_ses", r"visid_incap"],
        "body": [r"incapsula", r"blocked by", r"incapsula incident id"],
        "server": [r"imperva", r"incapsula"]
    },
    "Akamai": {
        "headers": [r"x-akamai-transformed", r"akamai-grn"],
        "cookies": [r"ak_bmsc", r"bm_sz", r"_akamai"],
        "body": [r"akamai", r"access denied", r"requested url was rejected"],
        "server": [r"akamaighost", r"akamai"]
    },
    "Sucuri": {
        "headers": [r"x-sucuri-id", r"x-sucuri-cache"],
        "cookies": [r"sucuri"],
        "body": [r"sucuri", r"access denied", r"sucuri cloudproxy"],
        "server": [r"sucuri"]
    },
    "F5 BIG-IP ASM": {
        "headers": [r"x-waf-status", r"x-cnection"],
        "cookies": [r"bigipserver", r"ts01", r"bigipserverpool"],
        "body": [r"f5 networks", r"the requested url was rejected", r"please consult with administrator"],
        "server": [r"bigip"]
    },
    "Fortinet FortiWeb": {
        "headers": [r"fortiwaf", r"fortiweb"],
        "cookies": [r"fortiwaf"],
        "body": [r"fortiweb", r"web application firewall", r"blocked by fortiweb"],
        "server": [r"fortiwaf", r"fortigate"]
    },
    "Barracuda": {
        "headers": [r"barra_counter_session"],
        "cookies": [r"barra_counter_session", r"barracuda"],
        "body": [r"barracuda", r"barracuda networks"],
        "server": [r"barracuda"]
    },
    "DenyAll / Raptor": {
        "headers": [r"set-cookie", r"sessioncookie"],
        "cookies": [r"sessioncookie"],
        "body": [r"denyall", r"condition failed"],
        "server": [r"denyall"]
    }
}

class WAFDetector:
    def __init__(self, domain):
        self.domain = domain
        self.base_url = f"https://{domain}" if not domain.startswith('http') else domain
        self.results = {"detected_wafs": [], "confidence": "low"}
        
    def check_signatures(self, headers, cookies, body, waf_name, sigs):
        score = 0
        matched = []
        
        # check headers
        for pattern in sigs.get("headers", []):
            for h_name, h_val in headers.items():
                if re.search(pattern, h_name, re.I) or re.search(pattern, h_val, re.I):
                    score += 2
                    matched.append(f"header:{h_name}")
                    
        # check server header specifically
        server_val = headers.get("Server", "")
        for pattern in sigs.get("server", []):
            if re.search(pattern, server_val, re.I):
                score += 3
                matched.append(f"server:{server_val}")
                
        # check cookies
        for pattern in sigs.get("cookies", []):
            for c_name in cookies.keys():
                if re.search(pattern, c_name, re.I):
                    score += 2
                    matched.append(f"cookie:{c_name}")
                    
        # check body
        for pattern in sigs.get("body", []):
            if re.search(pattern, body, re.I):
                score += 1
                matched.append(f"body_fragment")
                
        return score, matched

    async def probe_target(self, session, url, payload=""):
        """fetches a url and returns headers, cookies, and body"""
        try:
            target = f"{url}{payload}"
            async with session.get(target, timeout=10, allow_redirects=True, ssl=False) as resp:
                headers = resp.headers
                cookies = resp.cookies
                body = await resp.text()
                return headers, cookies, body, resp.status
        except Exception as e:
            return {}, {}, str(e), 0

    async def run(self):
        timeout = aiohttp.ClientTimeout(total=30)
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36"}
        
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            print(f"[*] Starting WAF fingerprinting on {self.domain}...")
            
            # phase 1: passive fingerprinting (normal request)
            print("[*] Phase 1: Passive header and cookie analysis...")
            h_passive, c_passive, b_passive, s_passive = await self.probe_target(session, self.base_url)
            
            total_scores = {}
            all_matches = {}
            
            for waf, sigs in WAF_SIGNATURES.items():
                score, matches = self.check_signatures(h_passive, c_passive, b_passive, waf, sigs)
                if score > 0:
                    total_scores[waf] = score
                    all_matches[waf] = matches

            # phase 2: active fingerprinting (trigger block page)
            print("[*] Phase 2: Active probing (triggering block page)...")
            # sql injection and xss probes to trigger waf rules
            probes = [
                "/?id=1%27%20OR%201=1--",
                "/?q=<script>alert(1)</script>",
                "/?file=../../../etc/passwd",
                "/?cmd=cat%20/etc/passwd"
            ]
            
            for probe in probes:
                h_active, c_active, b_active, s_active = await self.probe_target(session, self.base_url, probe)
                if s_active in [403, 406, 419, 429, 501]:
                    for waf, sigs in WAF_SIGNATURES.items():
                        score, matches = self.check_signatures(h_active, c_active, b_active, waf, sigs)
                        if score > 0:
                            total_scores[waf] = total_scores.get(waf, 0) + score
                            all_matches[waf] = list(set(all_matches.get(waf, []) + matches))

            # compile results
            if total_scores:
                sorted_wafs = sorted(total_scores.items(), key=lambda x: x[1], reverse=True)
                top_waf = sorted_wafs[0][0]
                top_score = sorted_wafs[0][1]
                
                if top_score >= 5:
                    confidence = "high"
                elif top_score >= 3:
                    confidence = "medium"
                else:
                    confidence = "low"
                    
                self.results["detected_wafs"] = [
                    {"name": waf, "score": score, "indicators": all_matches[waf]} 
                    for waf, score in sorted_wafs
                ]
                self.results["confidence"] = confidence
                print(f"[+] Primary WAF detected: {top_waf} (Confidence: {confidence})")
            else:
                print("[-] No known WAF signatures detected.")

            print("\n[*] Fingerprinting Complete. Dumping JSON report...")
            with open(f"{self.domain}_waf_recon.json", "w") as f:
                json.dump(self.results, f, indent=4)
            print(f"[+] Report saved to {self.domain}_waf_recon.json")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python waf_fingerprinter.py <target_domain.com>")
        sys.exit(1)
    
    target = sys.argv[1]
    detector = WAFDetector(target)
    asyncio.run(detector.run())
