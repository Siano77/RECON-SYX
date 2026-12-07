# language: Python, file: engine.py, target: Python 3.10+
import importlib
import os
import re
import sys
import tempfile

sys.path.append(os.path.abspath(os.path.dirname(__file__)))


def _import(name):
    return importlib.import_module(f"osint_modules.{name}")


async def run_domain_recon(domain: str) -> str:
    """Use the passive, public-metadata domain audit in the Telegram bot."""
    m = _import("domain_audit")
    return await m.run_domain_audit(domain)


async def run_deep_domain_audit(domain: str) -> str:
    return await run_domain_recon(domain)


async def run_port_scanner(target: str) -> str:
    m = _import("async_port_scanner")
    scanner = m.AsyncPortScanner(target)
    return await scanner.run()


async def run_waf_fingerprinter(domain: str) -> str:
    m = _import("waf_fingerprinter")
    detector = m.WAFDetector(domain)
    return await detector.run()


async def run_telegram_tracker(handle: str) -> str:
    handle = handle.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", handle):
        raise ValueError("Use a valid public Telegram username (5–32 letters, digits, or underscores).")
    m = _import("telegram_tracker")
    tracker = m.TelegramTracker(handle)
    await tracker.run()
    return f"{handle.lstrip('@')}_telegram_recon.json"


async def run_phone_tracker(number: str) -> str:
    m = _import("phone_tracker")
    tracker = m.PhoneTracker(number)
    return await tracker.run()


async def run_username_enumerator(username: str) -> str:
    username = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,30}", username):
        raise ValueError("Use a username of 1–30 letters, digits, dots, underscores, or hyphens.")
    m = _import("username_enumerator")
    enumerator = m.UsernameEnumerator(username)
    await enumerator.run()
    return f"{username}_username_recon.json"


async def run_email_audit(email: str) -> str:
    """Run the safe email metadata audit; never invoke the legacy tracker."""
    m = _import("email_audit")
    return await m.run_email_audit(email)


async def run_peak_passive(query: str) -> str:
    m = _import("peak_passive")
    return await m.run_peak_passive(query)


async def run_rdap_lookup(target: str) -> str:
    m = _import("rdap_lookup")
    return await m.run_rdap_lookup(target)


async def run_ct_lookup(domain: str) -> str:
    m = _import("ct_lookup")
    return await m.run_ct_lookup(domain)


async def run_ip_info(address: str) -> str:
    m = _import("ip_info")
    return await m.run_ip_info(address)


async def run_location_visualizer(query: str) -> tuple[str, str | None]:
    """Return a location report and optional map image path."""
    m = _import("location_visualizer")
    visualizer = m.LocationVisualizer(query)
    return await visualizer.run()


async def run_url_info(url: str) -> str:
    m = _import("url_info")
    return await m.run_url_info(url)


async def run_github_hunter(repo: str) -> str:
    """Audit one explicitly named repository with a Railway-stored token."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo.strip()):
        raise ValueError("Use owner/repository format, for example octocat/Hello-World.")
    if not os.environ.get("GITHUB_TOKEN"):
        raise RuntimeError("The operator must set GITHUB_TOKEN in Railway Variables first.")

    m = _import("github_secret_hunter")
    fd, output_path = tempfile.mkstemp(prefix="recon_syx_github_", suffix=".json")
    os.close(fd)
    os.unlink(output_path)
    try:
        await m.main([
            "--repo", repo.strip(),
            "--output", output_path,
            "--fail-on", "none",
            "--no-require-admin",
            "--quiet",
        ])
    except SystemExit as exc:
        try:
            os.remove(output_path)
        except OSError:
            pass
        raise RuntimeError(str(exc) if exc.code else "GitHub audit stopped before producing a report.") from exc
    return output_path if os.path.exists(output_path) else None


async def run_paste_scraper(target: str) -> str:
    m = _import("paste_scraper")
    scraper = m.PasteScraper(target)
    return await scraper.run()


async def run_experimental_osint(tool: str, target: str) -> str:
    """Run one disabled-by-default, allowlisted experimental self-test."""
    m = _import("experimental_osint")
    return await m.run_experimental_osint(tool, target)
