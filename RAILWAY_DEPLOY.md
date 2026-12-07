# Railway deployment

1. Push the project files to a GitHub repository and deploy that repository as a Railway service.
2. Keep `railpack.json` at the repository root. It selects the Python 3.12 release line and starts `railway_start.py`, rather than Railpack's automatic `bot.py` entry point.
3. In the Railway service's **Variables**, set `BOT_TOKEN` to the token from BotFather. Set optional `SUPPORT_URL` to a public HTTPS Telegram profile or channel link (for example, `https://t.me/your_username`) to activate the menu support button and `/support` command. For GitHub Repo Audit, set `GITHUB_TOKEN` to a dedicated fine-grained read-only token restricted to repositories you are authorized to audit. Set `ADMIN_IDS` to your numeric Telegram user ID, with multiple IDs comma-separated (example: `123456789,987654321`); this creates the initial protected administrator allowlist for `/admin` and the admin-only port scan. Do not enter usernames or `@` handles in this variable. `FORCED_CHANNEL_ID` is optional.
4. Deploy. Railway supplies `PORT` automatically; the launcher serves `/` on that port and starts the existing Telegram handlers using long polling.

If the deployment log still shows `python bot.py` as the start command, set the service's Start Command in Railway to `python railway_start.py` and redeploy. Do not set `WEBHOOK_URL` for this polling setup. If this bot was previously configured to use a Telegram webhook, remove that webhook before starting polling. Never commit the bot token to the repository.

Railway's local filesystem can be ephemeral. Attach a Railway Volume (for example, mounted at `/data`) and set `DATABASE_PATH=/data/recon_syx.db` in Variables; the database stores bans, dynamic admins, force-join overrides, user stats, scan counts, and saved image settings. Without a persistent volume, this state can be lost on redeploy. The schema upgrades any database file at the configured path in place and preserves its current user/image rows. When moving from the default path, copy the existing SQLite file into the volume before changing `DATABASE_PATH` if you need to retain that data.

## Admin panel and allowlists

After deployment, start a private chat with the bot and send `/admin`. The panel supports user statistics, `/adminusers`, ban/unban, broadcasts with an explicit preview plus a separate Confirm button, force-join settings, and dynamic admin add/remove. Keep at least one protected `ADMIN_IDS` entry so a mistake in dynamic-admin management cannot lock out all administrators. An admin added in the panel can use the five experimental commands only if their other private-test conditions are met; administrator status does not remove the exact target allowlists or expand the filtered reports to full native output.

For the private scanner test deployment, configure `OSINT_TEST_USERNAMES` and `OSINT_TEST_EMAILS` with exact identifiers you control, alongside `ENABLE_EXPERIMENTAL_OSINT_TESTS=1`. `ADMIN_IDS` uses numeric Telegram user IDs, comma-separated. See [BOT_USAGE.md](BOT_USAGE.md) for the complete variable-by-variable command setup and output limitations.

## Private test deployment for the five optional scanners

Do not enable these commands on the public bot. The safest setup is a separate Railway service with a separate Telegram bot token, used only by the operator. In that service, set `RAILPACK_INSTALL_CMD` to `bash install_experimental_tools.sh`; this installs the existing bot requirements plus Sherlock, Maigret, Holehe, GHunt, and h8mail into five independent environments. It does not change `requirements.txt` or the default start command. Build time and image size will increase.

Set `ENABLE_EXPERIMENTAL_OSINT_TESTS=1`, keep `ADMIN_IDS` limited to your numeric Telegram user ID, and configure `OSINT_TEST_USERNAMES` and `OSINT_TEST_EMAILS` with only the exact usernames and email addresses you control. All five handlers reject non-admins, non-private chats, disabled mode, and identifiers not on the corresponding allowlist. Each test is serialized through a single runner. Raw command output is never returned in Telegram; h8mail passwords and GHunt profile/event details are suppressed.

Full GHunt email recon requires your own GHunt `creds.m` file. Mount a private Railway Volume and set `GHUNT_CREDS_FILE` to its file path, for example `/data/ghunt/creds.m`. h8mail requires a provider configuration file with your own API keys; store it on the same or another private Volume and set `H8MAIL_CONFIG_PATH`, for example `/data/h8mail/h8mail_config.ini`. Provision those files securely outside Telegram and the source repository. GHunt's upstream credential format is not encrypted; treat the file as a password. The bot will refuse those two commands when the respective file path is missing.

Set both files to owner-only permissions (`chmod 600` or stricter). The wrapper checks the file mode and refuses to run if group or other users can read or write the file.

Test in the private chat with `/sherlock username`, `/maigret username`, `/holehe email@example.com`, `/ghunt email@example.com`, or `/h8mail email@example.com`. The identifier must first be included in the relevant allowlist. The bot makes no test requests during installation. Once testing is complete, set `ENABLE_EXPERIMENTAL_OSINT_TESTS=0` or remove it, remove the optional install command if you no longer need the packages, and delete any test credentials/configuration from the Volume. Keep these commands disabled for public launch. `/peak` and its underlying module are unchanged.

See [FIVE_TOOLS_RAILWAY_SETUP.md](FIVE_TOOLS_RAILWAY_SETUP.md) for the complete step-by-step setup for these five commands. See [BOT_USAGE.md](BOT_USAGE.md) for other commands, module scope, GitHub token setup, and data limitations. [THIRD_PARTY_TOOL_REVIEW.md](THIRD_PARTY_TOOL_REVIEW.md) records the assessment and current private-test restrictions for the five optional scanners.
