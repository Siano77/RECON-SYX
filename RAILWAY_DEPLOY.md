# Railway deployment

1. Push the project files to a GitHub repository and deploy that repository as a Railway service.
2. Keep `railpack.json` at the repository root. It selects the Python 3.12 release line and starts `railway_start.py`, rather than Railpack's automatic `bot.py` entry point.
3. In the Railway service's **Variables**, set `BOT_TOKEN` to the token from BotFather. For GitHub Repo Audit, set `GITHUB_TOKEN` to a dedicated fine-grained read-only token restricted to repositories you are authorized to audit. For the admin-only port scan, set `ADMIN_IDS` to the operator's numeric Telegram user ID or comma-separated IDs. `FORCED_CHANNEL_ID` is optional.
4. Deploy. Railway supplies `PORT` automatically; the launcher serves `/` on that port and starts the existing Telegram handlers using long polling.

If the deployment log still shows `python bot.py` as the start command, set the service's Start Command in Railway to `python railway_start.py` and redeploy. Do not set `WEBHOOK_URL` for this polling setup. If this bot was previously configured to use a Telegram webhook, remove that webhook before starting polling. Never commit the bot token to the repository.

Railway's local filesystem can be ephemeral. If you need `recon_syx.db` and saved image settings to survive redeploys, attach a Railway Volume and configure persistent storage before relying on those settings.

See [BOT_USAGE.md](BOT_USAGE.md) for commands, module scope, GitHub token setup, and data limitations.
