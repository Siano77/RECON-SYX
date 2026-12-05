# language: Python, file: github_secret_hunter.py, target: Python 3.10+
# dependencies: aiohttp
# auth: export GITHUB_TOKEN=github_pat_...
# scope: repos where your token has admin rights by default. use --no-require-admin only for authorized read-only audits.

import argparse
import asyncio
import base64
import fnmatch
import hashlib
import json
import math
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import quote

import aiohttp

API_BASE = "https://api.github.com"

SKIP_DIRS = {
    "node_modules", "vendor", ".git", "dist", "build", "__pycache__",
    ".venv", "venv", "target", ".next", ".nuxt", "coverage", ".idea", ".vscode"
}

SKIP_FILE_GLOBS = [
    "*.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "*.min.js", "*.map", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico",
    "*.pdf", "*.zip", "*.tar", "*.gz", "*.woff", "*.woff2", "*.ttf",
    "*.mp4", "*.mov", "*.so", "*.dll", "*.exe", "*.class", "*.jar"
]

SCAN_EXTENSIONS = {
    ".env", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".conf", ".properties", ".xml", ".py", ".js", ".ts", ".jsx", ".tsx",
    ".go", ".rb", ".php", ".java", ".kt", ".cs", ".sh", ".bash", ".ps1",
    ".tf", ".hcl", ".pem", ".key", ".crt", ".md"
}

SPECIAL_FILES = {
    "dockerfile", "jenkinsfile", "procfile", "credentials", "config",
    ".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials"
}

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Rule:
    def __init__(self, rule_id, severity, pattern, group=None, min_entropy=None, generic=False):
        self.rule_id = rule_id
        self.severity = severity
        self.pattern = re.compile(pattern)
        self.group = group
        self.min_entropy = min_entropy
        self.generic = generic


RULES = [
    Rule("private-key", "critical",
         r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    Rule("aws-access-key-id", "high",
         r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    Rule("github-token", "critical",
         r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{36})\b"),
    Rule("gitlab-pat", "critical",
         r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    Rule("slack-token", "high",
         r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    Rule("slack-webhook", "high",
         r"https://hooks\.slack\.com/services/T[A-Z0-9_]+/B[A-Z0-9_]+/[A-Za-z0-9]+"),
    Rule("stripe-secret-key", "critical",
         r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    Rule("google-api-key", "high",
         r"\bAIza[0-9A-Za-z_-]{35}\b"),
    Rule("sendgrid-api-key", "high",
         r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b"),
    Rule("twilio-api-key", "high",
         r"\bSK[0-9a-fA-F]{32}\b"),
    Rule("telegram-bot-token", "high",
         r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"),
    Rule("npm-token", "critical",
         r"\bnpm_[A-Za-z0-9]{36}\b"),
    Rule("pypi-token", "critical",
         r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b"),
    Rule("jwt", "medium",
         r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    Rule("database-url-with-credentials", "critical",
         r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:@/]+:[^\s@/]+@[^\s/]+"),
    Rule("generic-secret-assignment", "medium",
         r"(?i)\b(?:api[_-]?key|apikey|secret|token|passwd|password|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*[\"']?(?P<value>[A-Za-z0-9_\-./+=]{16,})[\"']?",
         group="value", min_entropy=3.5, generic=True),
]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_placeholder(value: str) -> bool:
    lowered = value.lower()
    markers = [
        "example", "changeme", "your_", "your-", "<", "dummy", "placeholder",
        "xxxx", "****", "not_a_secret", "secret_here", "insert_", "todo"
    ]
    if any(marker in lowered for marker in markers):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def redact(value: str) -> str:
    if len(value) > 12:
        return f"{value[:4]}…{value[-4:]}"
    return "***"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def parse_next_link(link_header: str):
    if not link_header:
        return None
    for part in link_header.split(","):
        match = re.search(r'<([^>]+)>;\s*rel="next"', part.strip())
        if match:
            return match.group(1)
    return None


class GitHubClient:
    def __init__(self, token: str, quiet=False):
        self.token = token
        self.quiet = quiet
        self.session = None

    async def __aenter__(self):
        self.session = aiohttp.ClientSession(headers={
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "authorized-repo-secret-hunter"
        })
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.session.close()

    def log(self, message):
        if not self.quiet:
            print(message)

    async def request(self, method, url, **kwargs):
        full_url = url if url.startswith("http") else f"{API_BASE}{url}"
        retries = 5

        for attempt in range(retries):
            async with self.session.request(method, full_url, **kwargs) as resp:
                headers = resp.headers

                if resp.status == 401:
                    raise SystemExit("[-] GitHub token rejected. Check GITHUB_TOKEN scopes and expiration.")

                if resp.status == 404:
                    return None, headers

                if resp.status in (403, 429):
                    remaining = headers.get("X-RateLimit-Remaining")
                    retry_after = headers.get("Retry-After")
                    reset_at = headers.get("X-RateLimit-Reset")

                    wait = 0
                    if retry_after:
                        wait = int(retry_after)
                    elif remaining == "0" and reset_at:
                        wait = max(0, int(reset_at) - int(time.time())) + 1
                    else:
                        wait = 30 * (attempt + 1)

                    if wait > 120:
                        raise RuntimeError(f"GitHub rate limit wait too long: {wait}s")
                    self.log(f"[!] Rate limited. Waiting {wait}s...")
                    await asyncio.sleep(wait)
                    continue

                if resp.status >= 500:
                    await asyncio.sleep(2 ** attempt)
                    continue

                if resp.status == 204:
                    return None, headers

                content_type = headers.get("Content-Type", "")
                if "application/json" in content_type:
                    return await resp.json(), headers
                return await resp.text(), headers

        raise RuntimeError(f"GitHub request failed after retries: {full_url}")

    async def paginate(self, url):
        while url:
            data, headers = await self.request("GET", url)
            if not isinstance(data, list):
                break
            for item in data:
                yield item
            url = parse_next_link(headers.get("Link", ""))

    async def list_repos(self, owner, include_forks=False, include_archived=False):
        first_url = f"/orgs/{owner}/repos?per_page=100&type=all"
        data, headers = await self.request("GET", first_url)

        if data is None:
            first_url = f"/users/{owner}/repos?per_page=100&type=owner"
            data, headers = await self.request("GET", first_url)

        if not isinstance(data, list):
            return

        for repo in data:
            if repo.get("fork") and not include_forks:
                continue
            if repo.get("archived") and not include_archived:
                continue
            yield repo

        next_url = parse_next_link(headers.get("Link", ""))
        while next_url:
            page_data, page_headers = await self.request("GET", next_url)
            if not isinstance(page_data, list):
                break
            for repo in page_data:
                if repo.get("fork") and not include_forks:
                    continue
                if repo.get("archived") and not include_archived:
                    continue
                yield repo
            next_url = parse_next_link(page_headers.get("Link", ""))

    async def get_repo(self, full_name):
        data, _ = await self.request("GET", f"/repos/{full_name}")
        return data


def is_admin_repo(repo, require_admin=True):
    if not require_admin:
        return True
    permissions = repo.get("permissions") or {}
    return bool(permissions.get("admin"))


def should_scan_path(path, size, max_size, include_globs, exclude_globs):
    if size is not None and size > max_size:
        return False

    lowered = path.lower()
    parts = lowered.split("/")
    basename = parts[-1]

    if any(part in SKIP_DIRS for part in parts[:-1]):
        return False

    if any(fnmatch.fnmatch(basename, pattern) for pattern in SKIP_FILE_GLOBS):
        return False

    if include_globs and not any(fnmatch.fnmatch(lowered, pattern.lower()) for pattern in include_globs):
        return False

    if exclude_globs and any(fnmatch.fnmatch(lowered, pattern.lower()) for pattern in exclude_globs):
        return False

    ext = os.path.splitext(basename)[1]
    if ext in SCAN_EXTENSIONS:
        return True
    if basename in SPECIAL_FILES or basename.startswith(".env"):
        return True

    return False


def scan_text(text, repo_full_name, branch, path, blob_sha):
    findings = []

    for rule in RULES:
        for match in rule.pattern.finditer(text):
            if rule.group and rule.group in match.groupdict():
                value = match.group(rule.group)
            else:
                value = match.group(0)

            if not value:
                continue

            if rule.generic and is_placeholder(value):
                continue

            if rule.min_entropy is not None and shannon_entropy(value) < rule.min_entropy:
                continue

            line = text.count("\n", 0, match.start()) + 1
            findings.append({
                "repo": repo_full_name,
                "branch": branch,
                "path": path,
                "line": line,
                "rule": rule.rule_id,
                "severity": rule.severity,
                "redacted": redact(value),
                "sha256": fingerprint(value),
                "blob_sha": blob_sha,
                "url": f"https://github.com/{repo_full_name}/blob/{quote(branch, safe='')}/{quote(path, safe='/')}#L{line}"
            })

    return findings


async def scan_repo(client, repo, args):
    full_name = repo["full_name"]
    branch = args.branch or repo.get("default_branch") or "main"

    if not is_admin_repo(repo, args.require_admin):
        client.log(f"[-] Skipping {full_name}: token lacks admin permission. Use --no-require-admin for authorized read-only audits.")
        return []

    client.log(f"[*] Scanning {full_name}@{branch}")

    tree_data, _ = await client.request(
        "GET",
        f"/repos/{full_name}/git/trees/{quote(branch, safe='')}?recursive=1"
    )

    if not tree_data or "tree" not in tree_data:
        client.log(f"[-] Could not read tree for {full_name}. Empty repo or unsupported branch.")
        return []

    if tree_data.get("truncated"):
        client.log(f"[!] Tree truncated for {full_name}. Large repo; scan may be incomplete.")

    candidates = [
        item for item in tree_data["tree"]
        if item.get("type") == "blob"
        and should_scan_path(
            item.get("path", ""),
            item.get("size"),
            args.max_size,
            args.path_include,
            args.path_exclude
        )
    ]

    client.log(f"[+] {full_name}: {len(candidates)} candidate files")

    semaphore = asyncio.Semaphore(args.concurrency)
    findings = []
    seen = set()

    async def process_blob(item):
        async with semaphore:
            path = item["path"]
            sha = item["sha"]

            blob, _ = await client.request("GET", f"/repos/{full_name}/git/blobs/{sha}")
            if not blob or blob.get("encoding") != "base64" or not blob.get("content"):
                return

            raw = base64.b64decode(blob["content"])
            if b"\x00" in raw:
                return

            text = raw.decode("utf-8", errors="ignore")
            if not text:
                return

            for finding in scan_text(text, full_name, branch, path, sha):
                key = (finding["repo"], finding["path"], finding["rule"], finding["sha256"])
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)
                    client.log(
                        f"[{finding['severity'].upper()}] {finding['repo']}/{finding['path']}:{finding['line']} "
                        f"{finding['rule']} {finding['redacted']}"
                    )

    await asyncio.gather(*(process_blob(item) for item in candidates))
    return findings


async def main(argv=None):
    parser = argparse.ArgumentParser(description="Authorized GitHub repo secret hunter with redacted output.")
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--owner", help="GitHub user or org to enumerate repos from")
    scope.add_argument("--repo", action="append", help="Explicit repo full name, e.g. owner/repo. Repeatable.")

    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"), help="GitHub token. Defaults to GITHUB_TOKEN env var.")
    parser.add_argument("--branch", help="Override branch. Default: repo default branch.")
    parser.add_argument("--max-size", type=int, default=400_000, help="Max file size in bytes. Default: 400000.")
    parser.add_argument("--concurrency", type=int, default=8, help="Concurrent blob fetches per repo. Default: 8.")
    parser.add_argument("--include-forks", action="store_true", help="Include forked repos when using --owner.")
    parser.add_argument("--include-archived", action="store_true", help="Include archived repos when using --owner.")
    parser.add_argument("--require-admin", action=argparse.BooleanOptionalAction, default=True,
                        help="Require token admin permission on repo. Default: true.")
    parser.add_argument("--path-include", action="append", default=[], help="Only scan paths matching glob. Repeatable.")
    parser.add_argument("--path-exclude", action="append", default=[], help="Skip paths matching glob. Repeatable.")
    parser.add_argument("--output", default="github_secret_report.json", help="JSON report path.")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high",
                        help="Exit non-zero if findings at or above this severity. Default: high.")
    parser.add_argument("--quiet", action="store_true", help="Reduce console output.")

    args = parser.parse_args(argv)

    if not args.token:
        raise SystemExit("[-] Missing token. Set GITHUB_TOKEN or pass --token.")

    async with GitHubClient(args.token, args.quiet) as client:
        repos = []
        seen_repos = set()

        if args.repo:
            for full_name in args.repo:
                repo = await client.get_repo(full_name)
                if not repo:
                    client.log(f"[-] Repo not found or inaccessible: {full_name}")
                    continue
                if repo["full_name"] not in seen_repos:
                    seen_repos.add(repo["full_name"])
                    repos.append(repo)

        if args.owner:
            async for repo in client.list_repos(args.owner, args.include_forks, args.include_archived):
                if repo["full_name"] not in seen_repos:
                    seen_repos.add(repo["full_name"])
                    repos.append(repo)

        if not repos:
            raise SystemExit("[-] No accessible repos found.")

        client.log(f"[*] Target repos: {len(repos)}")

        all_findings = []
        for repo in repos:
            all_findings.extend(await scan_repo(client, repo, args))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["repo"], f["path"], f["line"]))

    counts = {}
    for finding in all_findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {
            "owner": args.owner,
            "repos": [repo["full_name"] for repo in repos],
            "require_admin": args.require_admin
        },
        "summary": {
            "total_findings": len(all_findings),
            "by_severity": counts
        },
        "findings": all_findings
    }

    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)

    print(f"\n[*] Findings: {len(all_findings)}")
    for severity in ["critical", "high", "medium", "low"]:
        if counts.get(severity):
            print(f"    {severity}: {counts[severity]}")
    print(f"[+] Redacted report saved to {args.output}")

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in all_findings):
            sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
