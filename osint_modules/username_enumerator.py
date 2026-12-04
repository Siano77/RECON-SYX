# language: Python, file: username_enumerator.py, target: Python 3.10+
# *dependencies: aiohttp, asyncio, json, re*
import asyncio
import aiohttp
import json
import sys
import re

# platform signatures: (url_template, exists_condition, not_exists_condition)
# exists_condition: lambda(status, url, body) -> bool
PLATFORMS = {
    "GitHub": {
        "url": "https://github.com/{}",
        "check": lambda s, u, b: s == 200 and " contributions " in b.lower()
    },
    "Twitter": {
        "url": "https://twitter.com/{}",
        "check": lambda s, u, b: s == 200 and "profile" in b.lower()
    },
    "Instagram": {
        "url": "https://www.instagram.com/{}/",
        "check": lambda s, u, b: s == 200 and "profilepage" in b.lower()
    },
    "Reddit": {
        "url": "https://www.reddit.com/user/{}",
        "check": lambda s, u, b: s == 200 and "reddit" in b.lower() and "user" in u.lower()
    },
    "TikTok": {
        "url": "https://www.tiktok.com/@{}",
        "check": lambda s, u, b: s == 200 and "user" in b.lower()
    },
    "YouTube": {
        "url": "https://www.youtube.com/@{}",
        "check": lambda s, u, b: s == 200 and "channel" in b.lower()
    },
    "Medium": {
        "url": "https://medium.com/@{}",
        "check": lambda s, u, b: s == 200 and "profile" in b.lower()
    },
    "Pinterest": {
        "url": "https://www.pinterest.com/{}/",
        "check": lambda s, u, b: s == 200 and "pinterest" in b.lower()
    },
    "Snapchat": {
        "url": "https://www.snapchat.com/add/{}",
        "check": lambda s, u, b: s == 200 and "snapchat" in b.lower()
    },
    "Twitch": {
        "url": "https://www.twitch.tv/{}",
        "check": lambda s, u, b: s == 200 and "channel" in b.lower()
    },
    "SoundCloud": {
        "url": "https://soundcloud.com/{}",
        "check": lambda s, u, b: s == 200 and "soundcloud" in b.lower()
    },
    "Spotify": {
        "url": "https://open.spotify.com/user/{}",
        "check": lambda s, u, b: s == 200 and "spotify" in b.lower()
    },
    "DeviantArt": {
        "url": "https://www.deviantart.com/{}",
        "check": lambda s, u, b: s == 200 and "deviantart" in b.lower()
    },
    "Behance": {
        "url": "https://www.behance.net/{}",
        "check": lambda s, u, b: s == 200 and "behance" in b.lower()
    },
    "Dribbble": {
        "url": "https://dribbble.com/{}",
        "check": lambda s, u, b: s == 200 and "dribbble" in b.lower()
    },
    "Keybase": {
        "url": "https://keybase.io/{}",
        "check": lambda s, u, b: s == 200 and "keybase" in b.lower()
    },
    "GitLab": {
        "url": "https://gitlab.com/{}",
        "check": lambda s, u, b: s == 200 and "gitlab" in b.lower()
    },
    "Bitbucket": {
        "url": "https://bitbucket.org/{}/",
        "check": lambda s, u, b: s == 200 and "bitbucket" in b.lower()
    },
    "HackerRank": {
        "url": "https://www.hackerrank.com/{}",
        "check": lambda s, u, b: s == 200 and "hackerrank" in b.lower()
    },
    "LeetCode": {
        "url": "https://leetcode.com/{}/",
        "check": lambda s, u, b: s == 200 and "leetcode" in b.lower()
    },
    "Steam": {
        "url": "https://steamcommunity.com/id/{}",
        "check": lambda s, u, b: s == 200 and "steam" in b.lower()
    },
    "Xbox": {
        "url": "https://account.xbox.com/en-US/Profile?gamertag={}",
        "check": lambda s, u, b: s == 200 and "xbox" in b.lower()
    },
    "PlayStation": {
        "url": "https://my.playstation.com/profile/{}",
        "check": lambda s, u, b: s == 200 and "playstation" in b.lower()
    },
    "Telegram": {
        "url": "https://t.me/{}",
        "check": lambda s, u, b: s == 200 and "tgme_page" in b.lower()
    },
    "VK": {
        "url": "https://vk.com/{}",
        "check": lambda s, u, b: s == 200 and "vk.com" in b.lower()
    },
    "OK": {
        "url": "https://ok.ru/{}",
        "check": lambda s, u, b: s == 200 and "ok.ru" in b.lower()
    },
    "Tumblr": {
        "url": "https://{}.tumblr.com/",
        "check": lambda s, u, b: s == 200 and "tumblr" in b.lower()
    },
    "WordPress": {
        "url": "https://{}.wordpress.com/",
        "check": lambda s, u, b: s == 200 and "wordpress" in b.lower()
    },
    "Blogger": {
        "url": "https://{}.blogspot.com/",
        "check": lambda s, u, b: s == 200 and "blogspot" in b.lower()
    },
    "Patreon": {
        "url": "https://www.patreon.com/{}",
        "check": lambda s, u, b: s == 200 and "patreon" in b.lower()
    },
    "Ko-fi": {
        "url": "https://ko-fi.com/{}",
        "check": lambda s, u, b: s == 200 and "ko-fi" in b.lower()
    },
    "BuyMeACoffee": {
        "url": "https://www.buymeacoffee.com/{}",
        "check": lambda s, u, b: s == 200 and "buymeacoffee" in b.lower()
    },
    "ProductHunt": {
        "url": "https://www.producthunt.com/@{}",
        "check": lambda s, u, b: s == 200 and "producthunt" in b.lower()
    },
    "HackerNews": {
        "url": "https://news.ycombinator.com/user?id={}",
        "check": lambda s, u, b: s == 200 and "user" in b.lower()
    },
    "StackOverflow": {
        "url": "https://stackoverflow.com/users/{}",
        "check": lambda s, u, b: s == 200 and "stackoverflow" in b.lower()
    },
    "Quora": {
        "url": "https://www.quora.com/profile/{}",
        "check": lambda s, u, b: s == 200 and "quora" in b.lower()
    },
    "About.me": {
        "url": "https://about.me/{}",
        "check": lambda s, u, b: s == 200 and "about.me" in b.lower()
    },
    "Linktree": {
        "url": "https://linktr.ee/{}",
        "check": lambda s, u, b: s == 200 and "linktree" in b.lower()
    },
    "Bio.link": {
        "url": "https://bio.link/{}",
        "check": lambda s, u, b: s == 200 and "bio.link" in b.lower()
    },
    "Gravatar": {
        "url": "https://en.gravatar.com/{}",
        "check": lambda s, u, b: s == 200 and "gravatar" in b.lower()
    },
    "SlideShare": {
        "url": "https://www.slideshare.net/{}",
        "check": lambda s, u, b: s == 200 and "slideshare" in b.lower()
    },
    "Scribd": {
        "url": "https://www.scribd.com/{}",
        "check": lambda s, u, b: s == 200 and "scribd" in b.lower()
    },
    "Flickr": {
        "url": "https://www.flickr.com/people/{}",
        "check": lambda s, u, b: s == 200 and "flickr" in b.lower()
    },
    "500px": {
        "url": "https://500px.com/{}",
        "check": lambda s, u, b: s == 200 and "500px" in b.lower()
    },
    "Unsplash": {
        "url": "https://unsplash.com/@{}",
        "check": lambda s, u, b: s == 200 and "unsplash" in b.lower()
    },
    "Vimeo": {
        "url": "https://vimeo.com/{}",
        "check": lambda s, u, b: s == 200 and "vimeo" in b.lower()
    },
    "Dailymotion": {
        "url": "https://www.dailymotion.com/{}",
        "check": lambda s, u, b: s == 200 and "dailymotion" in b.lower()
    },
    "Mixcloud": {
        "url": "https://www.mixcloud.com/{}/",
        "check": lambda s, u, b: s == 200 and "mixcloud" in b.lower()
    },
    "ReverbNation": {
        "url": "https://www.reverbnation.com/{}",
        "check": lambda s, u, b: s == 200 and "reverbnation" in b.lower()
    },
    "Bandcamp": {
        "url": "https://{}.bandcamp.com/",
        "check": lambda s, u, b: s == 200 and "bandcamp" in b.lower()
    }
}

class UsernameEnumerator:
    def __init__(self, username):
        self.username = username
        self.results = {"username": username, "found_on": [], "not_found_on": [], "errors": []}
        self.semaphore = asyncio.Semaphore(30)

    async def check_platform(self, session, platform_name, platform_data):
        async with self.semaphore:
            url = platform_data["url"].format(self.username)
            try:
                async with session.get(url, timeout=10, allow_redirects=True, ssl=False) as resp:
                    status = resp.status
                    body = await resp.text()
                    
                    if platform_data["check"](status, url, body):
                        self.results["found_on"].append({"platform": platform_name, "url": url, "status": status})
                        print(f"[+] FOUND: {platform_name} -> {url}")
                    else:
                        self.results["not_found_on"].append(platform_name)
            except Exception as e:
                self.results["errors"].append({"platform": platform_name, "error": str(e)})

    async def run(self):
        timeout = aiohttp.ClientTimeout(total=60)
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36"
        }
        
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            print(f"[*] Starting username enumeration for '{self.username}' across {len(PLATFORMS)} platforms...")
            
            tasks = [self.check_platform(session, name, data) for name, data in PLATFORMS.items()]
            await asyncio.gather(*tasks)

            print(f"\n[*] Enumeration Complete.")
            print(f"[+] Found on {len(self.results['found_on'])} platforms")
            print(f"[-] Not found on {len(self.results['not_found_on'])} platforms")
            if self.results["errors"]:
                print(f"[!] Errors on {len(self.results['errors'])} platforms")

            with open(f"{self.username}_username_recon.json", "w") as f:
                json.dump(self.results, f, indent=4)
            print(f"[+] Report saved to {self.username}_username_recon.json")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python username_enumerator.py <username>")
        sys.exit(1)
    
    target = sys.argv[1]
    enumerator = UsernameEnumerator(target)
    asyncio.run(enumerator.run())
