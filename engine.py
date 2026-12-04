# language: Python, file: engine.py, target: Python 3.10+
import asyncio
import os
import sys
import importlib

sys.path.append(os.path.abspath(os.path.dirname(__file__)))

def _import(name):
    return importlib.import_module(f"osint_modules.{name}")

async def run_domain_recon(domain: str) -> str:
    m = _import("peak_osint")
    engine = m.ReconEngine(domain)
    return await engine.run()

async def run_port_scanner(target: str) -> str:
    m = _import("async_port_scanner")
    scanner = m.AsyncPortScanner(target)
    return await scanner.run()

async def run_waf_fingerprinter(domain: str) -> str:
    m = _import("waf_fingerprinter")
    detector = m.WAFDetector(domain)
    await detector.run()
    return f"{domain}_waf_recon.json"

async def run_telegram_tracker(handle: str) -> str:
    m = _import("telegram_tracker")
    tracker = m.TelegramTracker(handle)
    await tracker.run()
    return f"{handle.lstrip('@')}_telegram_recon.json"

async def run_phone_tracker(number: str) -> str:
    m = _import("phone_tracker")
    tracker = m.PhoneTracker(number)
    await tracker.run()
    safe = number.replace('+', '').replace(' ', '')
    return f"{safe}_phone_recon.json"

async def run_username_enumerator(username: str) -> str:
    m = _import("username_enumerator")
    enumerator = m.UsernameEnumerator(username)
    await enumerator.run()
    return f"{username}_username_recon.json"

async def run_email_tracker(email: str) -> str:
    m = _import("email_tracker")
    tracker = m.EmailTracker(email)
    await tracker.run()
    safe = email.replace('@', '_at_').replace('.', '_')
    return f"{safe}_email_recon.json"

async def run_github_hunter(token: str, repo: str) -> str:
    os.environ["GITHUB_TOKEN"] = token
    m = _import("github_secret_hunter")
    # run via CLI-style invocation for clean arg parsing
    old_argv = sys.argv
    sys.argv = ["github_secret_hunter.py", "--repo", repo, "--output", "github_report.json", "--fail-on", "none"]
    try:
        await m.main()
    finally:
        sys.argv = old_argv
    return "github_report.json"

async def run_paste_scraper(target: str) -> str:
    m = _import("paste_scraper")
    scraper = m.PasteScraper(target)
    await scraper.run()
    safe = target.replace('.', '_').replace('@', '_at_')
    return f"{safe}_paste_recon.json"
