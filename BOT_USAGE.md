# Recon Syx bot: setup and use

## Setup in Railway

Set `BOT_TOKEN` in the service Variables. For GitHub Repo Audit, also set `GITHUB_TOKEN` to a dedicated fine-grained GitHub token with read-only access to only repositories you own or are authorized to audit. The bot never asks for or accepts that token in Telegram chat. For the admin-only port scan, set `ADMIN_IDS` to the operator's numeric Telegram user ID (comma-separated if there are multiple admins). Railway supplies `PORT` automatically.

## Menu and commands

Use `/start` or `/menu` for the two-page keyboard, or `/help` for examples. The tools are also available as slash commands:

- `/domain example.com` — public DNS, TLS certificate, and standard HTTP security/technology-header metadata.
- `/phone +14155552671` — numbering-plan validation, formatting, region, number type, carrier label, and time zones. It cannot identify a subscriber or provide live location.
- `/username my_handle` — heuristic checks for public profile URLs. A match does not prove that profiles belong to the same person; some sites block automated requests.
- `/telegram public_channel` — public `t.me` preview metadata only. It cannot map a Telegram account to a phone number.
- `/github owner/repository` — scans one explicitly named repository using the read-only `GITHUB_TOKEN` in Railway. Findings are redacted. If a real credential is found, revoke/rotate it and remove it from the repository; do not copy it into chat.
- `/paste https://pastebin.com/PASTE_ID` — checks one supported public paste URL (Pastebin, dpaste, or paste.ee) up to 1 MB for secret-like patterns. It returns redacted indicators, not paste contents; it is not a global search.
- `/waf example.com` — passive hints from ordinary response headers only; it does not send attack payloads.
- `/port example.com` — admin-only common-port checks. It rejects private/non-public targets and should only be used on systems you own or have permission to assess.
- `/email you@example.com` — validates the address format and checks the domain's public MX, SPF, and DMARC DNS records, plus a public Gravatar profile lookup. The bot queries Gravatar using the email's MD5 hash and can return a public display name, profile URL, and photo links. It omits the email's local-part from the report and does not return Gravatar location or linked email addresses. Use only an address you own or are authorized to assess.
- `/peak example.com` — combines the passive domain audit, certificate-transparency names, and RDAP registration metadata. It does not scan discovered hosts, test takeovers, search historical endpoints, or extract secrets.
- `/whois example.com` — public RDAP registration dates, registrar name, status, nameservers, and DNSSEC status where available. Registrant phone, email, and postal contact details are deliberately omitted.
- `/ct example.com` — names recorded in public Certificate Transparency entries for the domain and its subdomains. CT names can be old or no longer active; the bot does not connect to or scan discovered names.
- `/ipinfo 8.8.8.8` — coarse country/region and network/ASN metadata for a public IP. The IP is sent to FreeIPAPI for this lookup. Results are approximate network metadata, not a person's or device's location.
- `/location 8.8.8.8` — sends a public IP to FreeIPAPI over HTTPS for approximate network coordinates; OpenStreetMap receives tile requests around the returned map area, not the submitted IP. An international-format phone number (for example, `+14155552671`) is parsed locally for numbering-region/carrier metadata and, for supported countries, an illustrative country-center map; only the generic map-tile requests go to OpenStreetMap. A 14/15-digit input is decoded locally as IMEI structure (TAC, serial portion, and checksum status); it is not looked up in a device database. No phone/IMEI location service is queried, and none of these results is live device tracking.
- `/urlinfo https://example.com/` — one bounded HTTPS request for status, selected response headers, and page title. It does not follow redirects or crawl pages.
- `/shareloc` — in a private chat with the bot, choose Telegram's attachment/location option and send your own one-time location (not live location). The bot replies with an OpenStreetMap pin link and does not persist or forward the coordinates. The location message and reply still exist in that Telegram chat.
- `/cancel` — exits the current prompt.

## Location and lost-device limits

The bot cannot obtain a device's live location from a phone number or IMEI. `/location` can estimate the network location of a public IP, but IP geolocation may identify an ISP/VPN gateway or regional centroid, not the user or device. Its phone map is only a broad country-center illustration where supported; its IMEI path only parses identifier structure and a check digit. It cannot access carrier location systems or Apple/Google device-finding services. Use the platform's official Find My/Find Hub feature, your carrier, or local authorities for a lost device. `/shareloc` is only a user-initiated one-time pin; live location is rejected.

## Coverage and limits

These checks are best-effort, not guaranteed or exhaustive. Public providers can rate-limit, block, change formats, or return stale information; CT lookup may be unavailable during a crt.sh outage. Although the email itself is not sent to Gravatar as plain text, an MD5 hash can sometimes be guessed for common addresses. The phone carrier and region values are numbering-plan metadata, not real-time subscriber or location data. IP-based network geography is approximate and should not be treated as a person's location. Domain, URL, RDAP, and CT reports describe public metadata, not ownership or proof of vulnerability. The GitHub audit inspects eligible files in the selected repository's default branch at the current tree; it does not search old commits, other repositories, or the entire GitHub platform. A WAF header hint is not proof of a specific product or security posture. No command provides covert device/person tracking, device-database IMEI lookup, account takeover, or vulnerability exploitation.
