# Railway deployment

1. Push the project files to a GitHub repository and deploy that repository as a Railway service.
2. In the Railway service's **Variables**, set `BOT_TOKEN` to the token from BotFather. `ADMIN_IDS` and `FORCED_CHANNEL_ID` are optional; set them only if you use those existing features.
3. Deploy. Railway uses the included `Procfile` (`python railway_start.py`) and supplies `PORT` automatically. The launcher serves a lightweight `/` health endpoint and starts the existing Telegram handlers using long polling.

Do not set `WEBHOOK_URL` for this polling setup. If this bot was previously configured to use a Telegram webhook, remove that webhook before starting polling. Never commit the bot token to the repository.

Railway's local filesystem can be ephemeral. If you need `recon_syx.db` and saved image settings to survive redeploys, attach a Railway Volume and configure persistent storage before relying on those settings.
