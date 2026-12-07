# Recon Syx bot: setup and use

## Setup in Railway

Set `BOT_TOKEN` in the service Variables. For the support button, set `SUPPORT_URL` to a public HTTPS Telegram profile or channel link, such as `https://t.me/your_username`. For GitHub Repo Audit, also set `GITHUB_TOKEN` to a dedicated fine-grained GitHub token with read-only access to only repositories you own or are authorized to audit. The bot never asks for or accepts that token in Telegram chat. Set `ADMIN_IDS` to the numeric Telegram user ID(s) of the initial trusted administrator(s), comma-separated with no `@` sign (for example, `123456789` or `123456789,987654321`). This Railway allowlist seeds bot administrators and cannot be removed from the panel. Railway supplies `PORT` automatically.

## Admin panel

An administrator opens `/admin` in a private chat. The panel shows registered-user totals, unbanned and banned counts, users seen in the last 24 hours, administrators, recorded scan counts, and force-join status. `/adminusers` lists up to 15 recent users with their Telegram IDs and ban status. The bot records only the tool name and timestamp for scan statistics; it does not save scan targets.

The panel can ban and unban a numeric Telegram user ID, add or remove dynamic administrators, and manage multiple required force-join chats. `/broadcast` starts the same broadcast-draft flow directly, and `/forcejoin` opens force-join settings. Railway `ADMIN_IDS` administrators are protected from removal, and the panel prevents removing the last administrator when no protected Railway admin exists. The bot blocks banned users before normal commands, menu messages, locations, and admin callbacks are handled. Admin controls and user lists are private-chat only.

Telegram's default command menu contains public commands only. Admin shortcuts and `/port` are assigned to each current administrator's private chat; the five experimental commands are included there only while `ENABLE_EXPERIMENTAL_OSINT_TESTS=1`. Startup refreshes scopes from `ADMIN_IDS` and the database, and adding or removing a dynamic administrator updates that user's scope. These menu hints do not replace the existing authorization checks: manually typing a restricted command does not grant access.

Broadcasting is available from the panel. The bot first displays the exact message with Confirm and Cancel buttons; it does not send anything until an administrator presses Confirm. It sends to registered, unbanned users only. Delivery can fail for users who blocked the bot or whose accounts are unavailable.

The admin-panel force-join list overrides `FORCED_CHANNEL_IDS` and the legacy `FORCED_CHANNEL_ID` after an administrator saves or disables it. If no panel override has been saved, Railway variables are used. For reliable persistence of dynamic admins, bans, settings, and user statistics across redeployments, attach a Railway Volume (for example, mounted at `/data`) and set `DATABASE_PATH=/data/recon_syx.db`; without persistent storage, these database settings may be lost on redeploy.

## Forced channel membership

Use Railway's optional `FORCED_CHANNEL_IDS` variable to require membership in multiple channels or groups. Put public usernames or numeric Telegram chat IDs on one comma-separated line, for example `@newschannel,@community,-1001234567890`. Users must join **every** listed chat; joining just one is not enough. For a single chat, the older `FORCED_CHANNEL_ID` variable remains supported as a fallback. Leave both variables empty to disable the environment-configured gate.

In Telegram, an administrator can send `/forcejoin` in a private chat, choose **Set required chats**, and send one chat per line. Use `@publicusername` for a public chat. For a private chat, use `-1001234567890|https://t.me/+InviteCode` so the bot can show the correct join button. The bot must be an administrator in every required chat for Telegram membership checks to work reliably. Users who have not joined all chats see a join button for each outstanding public link or configured private invite; after joining, they should retry the command. A private chat without an invite URL can still be checked, but the bot cannot display a join button for it.

Saving a list in `/forcejoin` overrides the Railway values. Choose **Disable force-join** or send `none` to disable the gate through a persistent admin-panel override. `/cancel` remains available to clear an active prompt.

## Menu and commands

Use `/start` or `/menu` for the two-page keyboard, or `/help` for examples. The tools are also available as slash commands:

The **Support** button appears on both menu pages. `/support` displays a link button if `SUPPORT_URL` contains a valid Telegram profile or channel URL; if it is unset or invalid, the bot shows a setup notice instead.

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
- `/support` — open the configured owner or support-channel link. Set `SUPPORT_URL` in Railway Variables to a public `https://t.me/...` or `https://telegram.me/...` link.
- `/cancel` — exits the current prompt.

## Private experimental self-tests

The five upstream scanners are separate slash commands for private testing only; they are not added to the public keyboard. Use a separate, private Railway bot deployment for testing. The commands are disabled unless `ENABLE_EXPERIMENTAL_OSINT_TESTS=1`, the sender is an administrator (initially set by `ADMIN_IDS`, or later added in `/admin`), the chat is private, and the submitted identifier exactly matches an operator-set allowlist entry. Set `OSINT_TEST_USERNAMES` for Sherlock and Maigret and `OSINT_TEST_EMAILS` for Holehe, GHunt, and h8mail. Comma-separate entries if needed. These settings do not prove account ownership, so only add identifiers you control.

For a complete Railway walkthrough—including pinned installation, GHunt/h8mail credential files, per-command usage, and troubleshooting—see [FIVE_TOOLS_RAILWAY_SETUP.md](FIVE_TOOLS_RAILWAY_SETUP.md).

Install the pinned scanners into isolated virtual environments by setting Railway's install command (`RAILPACK_INSTALL_CMD`) to `bash install_experimental_tools.sh`. The script first installs the existing `requirements.txt`, then installs each scanner separately; the shared bot pins remain unchanged. The default build command remains unchanged unless this opt-in is selected. These commands do **not** return the full native reports, even when run by an admin: raw output is filtered and discarded, and each wrapper sends only a limited summary. `/sherlock username` and `/maigret username` report positive HTTPS profile URLs; Maigret checks up to its top 500 sites with recursion disabled and low concurrency. `/holehe email@example.com` reports positive service names only, not recovery contacts. `/ghunt email@example.com` requires the operator's own `creds.m` file via `GHUNT_CREDS_FILE` and reports only profile/service-presence indicators. `/h8mail email@example.com` requires a provider configuration file via `H8MAIL_CONFIG_PATH` and reports provider/count indicators only; passwords and raw breach output are discarded.

For GHunt and h8mail, place the credential/configuration files on a private Railway Volume, restrict access to the operator, and set the corresponding file-path variable. Never send cookies, API keys, credentials, arbitrary target lists, or breach corpora through Telegram. GHunt's credential file is not encrypted by its upstream format, so treat it as an account secret. The allowlist applies to targets, not credentials. Unset `ENABLE_EXPERIMENTAL_OSINT_TESTS` or set it to `0` before public use; remove the custom tool install command as well if the optional environments are no longer needed. No tool was run against a target during development.

Make each credential/configuration file owner-only (`chmod 600` or stricter); the runner rejects files with group/other permissions.

## Location and lost-device limits

The bot cannot obtain a device's live location from a phone number or IMEI. `/location` can estimate the network location of a public IP, but IP geolocation may identify an ISP/VPN gateway or regional centroid, not the user or device. Its phone map is only a broad country-center illustration where supported; its IMEI path only parses identifier structure and a check digit. It cannot access carrier location systems or Apple/Google device-finding services. Use the platform's official Find My/Find Hub feature, your carrier, or local authorities for a lost device. `/shareloc` is only a user-initiated one-time pin; live location is rejected.

## Coverage and limits

These checks are best-effort, not guaranteed or exhaustive. Public providers can rate-limit, block, change formats, or return stale information; CT lookup may be unavailable during a crt.sh outage. Although the email itself is not sent to Gravatar as plain text, an MD5 hash can sometimes be guessed for common addresses. The phone carrier and region values are numbering-plan metadata, not real-time subscriber or location data. IP-based network geography is approximate and should not be treated as a person's location. Domain, URL, RDAP, and CT reports describe public metadata, not ownership or proof of vulnerability. The GitHub audit inspects eligible files in the selected repository's default branch at the current tree; it does not search old commits, other repositories, or the entire GitHub platform. A WAF header hint is not proof of a specific product or security posture. No command provides covert device/person tracking, device-database IMEI lookup, account takeover, or vulnerability exploitation.
