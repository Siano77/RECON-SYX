"""Private, allowlisted wrappers for optional OSINT command-line tools.

These tools run only from separate virtual environments created by
install_experimental_tools.sh. Raw tool output is never returned to Telegram.
"""
import asyncio
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import config


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TOOLS_ROOT = Path(os.environ.get("EXPERIMENTAL_OSINT_DIR", PROJECT_ROOT / ".experimental-tools")).resolve()
USERNAME_TOOLS = {"sherlock", "maigret"}
EMAIL_TOOLS = {"holehe", "ghunt", "h8mail"}
TOOL_TIMEOUTS = {
    "sherlock": 300,
    "maigret": 600,
    "holehe": 180,
    "ghunt": 180,
    "h8mail": 180,
}
_RUN_LOCK = asyncio.Lock()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_EMAIL_RE = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}")
_USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,30}")
_SAFE_H8MAIL_SOURCES = {
    "HIBP", "HUNTER_PUB", "HUNTER_RELATED", "EMAILREP", "SNUS", "LOCAL",
    "BC_PASS", "LEAKLOOKUP", "LKLP", "WLI", "SCYLLA", "DHASHD", "INTELX",
    "BREACHDR",
}


def _enabled() -> bool:
    return config.EXPERIMENTAL_OSINT_TEST_MODE


def _normalize_target(tool: str, target: str) -> str:
    target = target.strip()
    if tool in USERNAME_TOOLS:
        target = target.lstrip("@").strip()
        if not _USERNAME_RE.fullmatch(target):
            raise ValueError("Send one username containing only letters, digits, dots, underscores, or hyphens.")
        allowed = config.OSINT_TEST_USERNAMES
        normalized = target.casefold()
    elif tool in EMAIL_TOOLS:
        if not _EMAIL_RE.fullmatch(target):
            raise ValueError("Send one valid email address from the configured self-test allowlist.")
        allowed = config.OSINT_TEST_EMAILS
        normalized = target.casefold()
    else:
        raise ValueError("Unknown experimental tool.")

    if normalized not in {item.casefold() for item in allowed}:
        raise ValueError("This test identifier is not in the operator-configured self-test allowlist.")
    return target


def _require_tool(tool: str) -> Path:
    executable = TOOLS_ROOT / tool / "bin" / tool
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise RuntimeError(
            f"The isolated {tool} environment is not installed. For a private test deployment, set Railway's install command to `bash install_experimental_tools.sh`."
        )
    return executable


def _require_private_file(path_value: str, variable_name: str, description: str) -> Path:
    path = Path(path_value).expanduser().resolve()
    if not path.is_file():
        raise RuntimeError(f"Set {variable_name} to your {description} on a private Railway Volume.")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise RuntimeError(f"Restrict {variable_name} to owner-only permissions (for example, chmod 600).")
    return path


def _clean_url(raw: str) -> str | None:
    raw = raw.rstrip(".,;)]}\"'")
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    return urlunsplit(("https", parsed.netloc, parsed.path, "", ""))


def _parse_username_results(tool: str, output: str) -> list[str]:
    results = set()
    for raw_line in _ANSI_RE.sub("", output).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if tool == "sherlock":
            positive = line.startswith("[+]")
        else:
            positive = bool(re.search(r"\[\+\]|\bclaimed\b|✅", line, re.IGNORECASE))
        if not positive:
            continue
        for candidate in re.findall(r"https://[^\s\"'<>]+", line):
            safe = _clean_url(candidate)
            if safe:
                results.add(safe)
    return sorted(results)


def _parse_holehe_results(output: str) -> list[str]:
    results = set()
    for raw_line in _ANSI_RE.sub("", output).splitlines():
        match = re.match(r"\s*\[\+\]\s+([A-Za-z0-9.-]+)", raw_line)
        if match:
            results.add(match.group(1).lower())
    return sorted(results)


def _parse_ghunt_report(path: Path) -> list[str]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ["GHunt completed without a readable public-profile report."]
    container = report.get("PROFILE_CONTAINER") if isinstance(report, dict) else None
    if not isinstance(container, dict):
        return ["No public Google profile container was returned."]
    lines = ["Public Google profile container: found."]
    lines.append("Play Games profile: present." if container.get("play_games") else "Play Games profile: not returned.")
    lines.append("Public Calendar data: present." if container.get("calendar") else "Public Calendar data: not returned.")
    maps = container.get("maps")
    lines.append("Maps statistics: present; individual details are withheld." if isinstance(maps, dict) and maps.get("stats") else "Maps statistics: not returned.")
    return lines


def _parse_h8mail_summary(output: str) -> list[str]:
    marker = "SAFE_SUMMARY:"
    line = next((row for row in reversed(output.splitlines()) if row.startswith(marker)), None)
    if line is None:
        return ["h8mail completed without a structured safe summary; raw output was discarded."]
    try:
        data = json.loads(line[len(marker):])
    except json.JSONDecodeError:
        return ["h8mail completed without a structured safe summary; raw output was discarded."]
    counts = data if isinstance(data, dict) else {}
    sources = []
    for source, count in counts.items():
        if source in _SAFE_H8MAIL_SOURCES and isinstance(count, int) and count > 0:
            sources.append(f"{source}: {count} finding record(s)")
    return sources or ["No source finding records were reported by the configured h8mail providers."]


def _write_report(tool: str, lines: list[str]) -> str:
    content = "RECON SYX · PRIVATE EXPERIMENTAL SELF-TEST\n"
    content += f"Tool: {tool}\n\n"
    content += "\n".join(lines)
    content += "\n\nRaw tool output and detailed personal or credential data were not included.\n"
    fd, path = tempfile.mkstemp(prefix="recon_syx_test_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as report:
            report.write(content)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


async def _communicate(command: list[str], *, cwd: str, env: dict[str, str], timeout: int) -> tuple[int, str]:
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=cwd,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        if process.returncode is None:
            process.kill()
        await process.communicate()
        raise RuntimeError("The test scan reached its time limit. No raw output was retained.") from exc
    except asyncio.CancelledError:
        if process.returncode is None:
            process.kill()
        await process.communicate()
        raise
    if len(stdout) > 8_000_000 or len(_stderr) > 8_000_000:
        raise RuntimeError("The tool returned an oversized report, which was discarded.")
    return process.returncode or 0, stdout.decode("utf-8", errors="replace")


def _command(tool: str, target: str, temp_dir: Path, env: dict[str, str]) -> tuple[list[str], dict[str, str]]:
    executable = _require_tool(tool)
    tool_env = dict(env)
    if tool == "sherlock":
        return [str(executable), "--no-color", "--timeout", "8", target], tool_env
    if tool == "maigret":
        return [
            str(executable), target,
            "--no-recursion", "--no-autoupdate", "--max-connections", "3",
            "--timeout", "8", "--retries", "0", "--top-sites", "500",
            "--no-color",
        ], tool_env
    if tool == "holehe":
        return [
            str(executable), target,
            "--only-used", "--no-color", "--no-clear", "--no-password-recovery",
            "--timeout", "8",
        ], tool_env
    if tool == "ghunt":
        credential_file = os.environ.get("GHUNT_CREDS_FILE", "").strip()
        if not credential_file:
            raise RuntimeError("Set GHUNT_CREDS_FILE to your own GHunt creds.m file on a private Railway Volume. Never send cookies or credentials in Telegram.")
        credential_path = _require_private_file(credential_file, "GHUNT_CREDS_FILE", "GHunt creds.m file")
        home = temp_dir / "ghunt-home"
        creds_dir = home / ".malfrats" / "ghunt"
        creds_dir.mkdir(parents=True, mode=0o700)
        (creds_dir / "creds.m").symlink_to(credential_path)
        tool_env["HOME"] = str(home)
        report_path = temp_dir / "ghunt-report.json"
        tool_env["RECON_GHUNT_REPORT"] = str(report_path)
        return [str(executable), "email", target, "--json", str(report_path)], tool_env
    if tool == "h8mail":
        config_file = os.environ.get("H8MAIL_CONFIG_PATH", "").strip()
        if not config_file:
            raise RuntimeError("Set H8MAIL_CONFIG_PATH to your protected h8mail provider-config file on a private Railway Volume. Never send API keys in Telegram.")
        config_path = _require_private_file(config_file, "H8MAIL_CONFIG_PATH", "h8mail provider-config file")
        python = TOOLS_ROOT / "h8mail" / "bin" / "python"
        runner = Path(__file__).with_name("h8mail_safe_runner.py")
        return [str(python), str(runner), target, str(config_path)], tool_env
    raise ValueError("Unknown experimental tool.")


async def run_experimental_osint(tool: str, raw_target: str) -> str:
    """Run one allowlisted self-test, return only a redacted report file."""
    if not _enabled():
        raise RuntimeError("Experimental OSINT tests are disabled. Set ENABLE_EXPERIMENTAL_OSINT_TESTS=1 only on a private test deployment.")
    target = _normalize_target(tool, raw_target)
    async with _RUN_LOCK:
        with tempfile.TemporaryDirectory(prefix="recon_syx_" + tool + "_") as working_dir:
            temp_dir = Path(working_dir)
            env = dict(os.environ)
            command, env = _command(tool, target, temp_dir, env)
            return_code, output = await _communicate(
                command,
                cwd=working_dir,
                env=env,
                timeout=TOOL_TIMEOUTS[tool],
            )
            if return_code != 0:
                raise RuntimeError(f"The {tool} self-test failed (exit code {return_code}). Raw output was discarded; check the private test service configuration.")

            if tool in USERNAME_TOOLS:
                matches = _parse_username_results(tool, output)
                lines = [f"Found {len(matches)} profile URL(s)."] + matches if matches else ["No positive profile URL was reported."]
            elif tool == "holehe":
                services = _parse_holehe_results(output)
                lines = [f"Found {len(services)} service indicator(s)."] + services if services else ["No positive service indicators were reported."]
            elif tool == "ghunt":
                lines = _parse_ghunt_report(Path(env.get("RECON_GHUNT_REPORT", "")))
            else:
                lines = _parse_h8mail_summary(output)

            return _write_report(tool, lines)
