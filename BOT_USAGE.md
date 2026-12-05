# Recon Syx bot: setup and use

## Setup in Railway

Set `BOT_TOKEN` in the service Variables. For GitHub Repo Audit, also set `GITHUB_TOKEN` to a dedicated fine-grained GitHub token with read-only access to only the repository or repositories you are authorized to audit. The bot never asks for or accepts that token in Telegram chat. For the admin-only port scan, set `ADMIN_IDS` to the bot operator's numeric Telegram user ID (comma-separated if there are multiple admins). Railway provides `PORT` automatically.

## Menu and commands

Use `/start` or `/menu` for the two-page keyboard, or `/help` for examples. The same tools can be started with slash commands:

- `/domain example.com` — public DNS records, TLS certificate metadata, and standard HTTP security/technology headers.
- `/phone +14155552671` — numbering-plan validation, formatting, region description, number type, carrier label, and time zones. It cannot identify a subscriber or provide live location.
- `/username my_handle` — heuristic checks for public profile URLs. A match is not proof that profiles belong to the same person; some sites block automated requests.
- `/telegram public_channel` — reads public `t.me` preview metadata only. It cannot map a Telegram account to a phone number.
- `/github owner/repository` — scans one explicitly named repository using the `GITHUB_TOKEN` stored in Railway. The token must have read access. The bot's report redacts secret-like values and includes hashes for deduplication. If a real credential is found, revoke/rotate it and remove it from the repository; do not copy it into chat.
- `/paste https://pastebin.com/PASTE_ID` — audits one paste URL you own or are authorized to assess. Supported hosts are Pastebin, dpaste, and paste.ee. This is not a global keyword/leak search; it returns redacted indicators, never raw paste contents.
- `/waf example.com` — checks normal public response-header hints only. It does not send SQL-injection, XSS, traversal, or command-execution probes.
- `/port example.com` — available only to IDs listed in `ADMIN_IDS`; checks a small common-port list and refuses private/non-public DNS results. Use it only on assets you own or have explicit permission to test.
- `/cancel` — exits the current prompt.

## Coverage and limits

These checks are best-effort, not guaranteed or exhaustive. Public sites may rate-limit, block, change markup, or return stale information. Phone carrier and region data are numbering-plan metadata, not real-time subscriber or location data. The GitHub audit inspects eligible files in the selected repository's default branch at the current tree; it does not search old commits, other repositories, private paste services, or the entire GitHub platform. Paste URL audits require a direct supported URL and have a 1 MB content limit. A WAF header hint is not proof of a specific product or security posture. The domain audit does not exploit vulnerabilities.
