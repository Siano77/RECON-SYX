"""Railway entry point for the existing Recon Syx Telegram bot.

Keeps bot.py and its existing handlers unchanged while starting the Telegram
application using python-telegram-bot's supported async lifecycle.
"""
import asyncio

from aiohttp import web
from telegram.ext import Application
from telegram.error import TelegramError

import bot as handlers
import config
import database


async def start_health_server():
    """Bind Railway's assigned port so the web service remains healthy."""
    app = web.Application()
    app.router.add_get("/", lambda request: web.Response(text="Recon Syx Online."))
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.WEBHOOK_PORT)
    await site.start()
    return runner


async def run():
    if not config.BOT_TOKEN:
        raise RuntimeError(
            "BOT_TOKEN is not set. Add it in Railway: Service > Variables."
        )

    # The original bot handlers use this database, so ensure its tables exist.
    await database.init_db()

    application = Application.builder().token(config.BOT_TOKEN).build()
    handlers.register_handlers(application)

    initialized = False
    health_runner = None
    try:
        await application.initialize()
        initialized = True
        try:
            await application.bot.set_my_commands(handlers.BOT_COMMANDS)
        except TelegramError:
            # Bot command hints are optional; a temporary API failure must not stop the bot.
            pass
        await handlers.sync_admin_command_menus(application)
        await application.start()
        await application.updater.start_polling()
        health_runner = await start_health_server()
        await asyncio.Event().wait()
    finally:
        if health_runner is not None:
            await health_runner.cleanup()
        if application.updater is not None and application.updater.running:
            await application.updater.stop()
        if application.running:
            await application.stop()
        if initialized:
            await application.shutdown()


if __name__ == "__main__":
    asyncio.run(run())
