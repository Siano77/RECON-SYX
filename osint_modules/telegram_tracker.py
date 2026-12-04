# language: Python, file: telegram_tracker.py, target: Python 3.10+
# *dependencies: aiohttp, asyncio, re, json*
import asyncio
import aiohttp
import re
import json
import sys

class TelegramTracker:
    def __init__(self, target_handle):
        # strip leading @ if present
        self.handle = target_handle.lstrip('@')
        self.base_url = f"https://t.me/{self.handle}"
        self.results = {
            "handle": self.handle,
            "status": "unknown",
            "profile_type": "unknown",
            "name": None,
            "bio_description": None,
            "profile_pic_url": None,
            "member_count": None,
            "language": None
        }

    async def fetch_tme_preview(self, session):
        """scrapes the public t.me web preview for og: meta tags"""
        try:
            async with session.get(self.base_url, timeout=15, allow_redirects=True) as resp:
                if resp.status == 200:
                    html = await resp.text()
                    
                    # check if the handle actually exists
                    if "If you have <strong>Telegram</strong>, you can contact" in html and "og:title" not in html:
                        self.results["status"] = "not_found_or_private"
                        return

                    self.results["status"] = "found"

                    # extract og:title (Name or Channel Title)
                    title_match = re.search(r'<meta\s+property="og:title"\s+content="([^"]+)"', html, re.I)
                    if title_match:
                        self.results["name"] = title_match.group(1)

                    # extract og:description (Bio or Channel Description)
                    desc_match = re.search(r'<meta\s+property="og:description"\s+content="([^"]+)"', html, re.I)
                    if desc_match:
                        self.results["bio_description"] = desc_match.group(1)

                    # extract og:image (Profile Picture)
                    img_match = re.search(r'<meta\s+property="og:image"\s+content="([^"]+)"', html, re.I)
                    if img_match:
                        self.results["profile_pic_url"] = img_match.group(1)

                    # determine if it's a channel/group by looking for subscriber counts
                    # channels usually have "subscribers" or "members" in the text
                    if re.search(r'\d+\s+(subscribers|members)', html, re.I):
                        self.results["profile_type"] = "channel_or_group"
                        count_match = re.search(r'(\d[\d\s,]*)\s+(subscribers|members)', html, re.I)
                        if count_match:
                            self.results["member_count"] = count_match.group(1).strip().replace(',', '')
                    else:
                        self.results["profile_type"] = "personal_account"

                    print(f"[+] Telegram Profile Found: {self.results['name']} ({self.results['profile_type']})")
                else:
                    self.results["status"] = f"http_error_{resp.status}"
        except Exception as e:
            print(f"[-] t.me fetch failed: {e}")
            self.results["status"] = "fetch_error"

    async def fetch_tgstat_analytics(self, session):
        """queries tgstat for public channel analytics (members, language, category)"""
        if self.results["profile_type"] != "channel_or_group":
            return

        tgstat_url = f"https://tgstat.com/channel/@{self.handle}"
        try:
            async with session.get(tgstat_url, timeout=15) as resp:
                if resp.status == 200:
                    html = await resp.text()
                    
                    # extract language
                    lang_match = re.search(r'Language:\s*</td>\s*<td>([^<]+)</td>', html, re.I)
                    if lang_match:
                        self.results["language"] = lang_match.group(1).strip()
                        
                    # extract category
                    cat_match = re.search(r'Category:\s*</td>\s*<td>([^<]+)</td>', html, re.I)
                    if cat_match:
                        self.results["category"] = cat_match.group(1).strip()

                    print(f"[+] TGStat Analytics: Lang={self.results.get('language')}, Cat={self.results.get('category')}")
        except Exception:
            pass # fail open if tgstat is down or blocks

    async def run(self):
        timeout = aiohttp.ClientTimeout(total=30)
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36"
        }
        
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            print(f"[*] Starting Telegram recon on @{self.handle}...")
            
            # phase 1: basic profile extraction
            await self.fetch_tme_preview(session)
            
            # phase 2: deep analytics if it's a channel
            if self.results["status"] == "found":
                await self.fetch_tgstat_analytics(session)

            # output
            print("\n[*] Telegram Recon Complete. Dumping JSON report...")
            with open(f"{self.handle}_telegram_recon.json", "w") as f:
                json.dump(self.results, f, indent=4)
            print(f"[+] Report saved to {self.handle}_telegram_recon.json")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python telegram_tracker.py <@username_or_handle>")
        sys.exit(1)
    
    target = sys.argv[1]
    tracker = TelegramTracker(target)
    asyncio.run(tracker.run())
