"""Telegram interface for public-source research and authorized asset checks."""
import asyncio
import logging
import os
import time

from aiohttp import web
from telegram import (
    BotCommand,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    ReplyKeyboardMarkup,
    Update,
)
from telegram.error import TelegramError
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

import config
import database
import engine


logger = logging.getLogger(__name__)

MENU_PAGES = [
    [
        ["🌐 Domain Audit", "📱 Number Info"],
        ["🔎 Public Username", "💬 Public Telegram Page"],
        ["🔐 GitHub Repo Audit", "📄 Paste URL Audit"],
        ["🛡 Passive WAF Check", "🔌 Authorized Port Scan"],
        ["❔ Help", "➡️ Next Page"],
    ],
    [
        ["✉️ Email Audit", "📊 Passive Peak"],
        ["🪪 WHOIS / RDAP", "📜 Certificate Transparency"],
        ["🌐 IP Network Info", "🔗 HTTPS URL Info"],
        ["🗺 Location Visualizer", "📍 Share One-Time Location"],
        ["⬅️ Previous Page", "✖️ Cancel"],
    ],
]

MENU_ACTIONS = {
    "🌐 Domain Audit": "domain",
    "📱 Number Info": "phone",
    "🔎 Public Username": "username",
    "💬 Public Telegram Page": "telegram",
    "🔐 GitHub Repo Audit": "github",
    "📄 Paste URL Audit": "paste",
    "🛡 Passive WAF Check": "waf",
    "🔌 Authorized Port Scan": "port",
    "✉️ Email Audit": "email",
    "📊 Passive Peak": "peak",
    "🪪 WHOIS / RDAP": "whois",
    "📜 Certificate Transparency": "ct",
    "🌐 IP Network Info": "ipinfo",
    "🔗 HTTPS URL Info": "urlinfo",
    "🗺 Location Visualizer": "location",
    "📍 Share One-Time Location": "shareloc",
}

PROMPTS = {
    "domain": "Send a public domain you own or are authorized to assess (example.com). Reports DNS, TLS and standard HTTP security-header metadata.",
    "phone": "Send a phone number in international format (for example, +14155552671). This returns static numbering-plan metadata only—not an owner or live location.",
    "username": "Send a public username you own or are authorized to check. Results are URL-presence indicators and may be false positives.",
    "telegram": "Send a public Telegram username or channel handle. Only public t.me page metadata is checked; phone-number discovery is not supported.",
    "github": "Send one repository as owner/repository (example: octocat/Hello-World). The bot reads GITHUB_TOKEN from Railway Variables; never send a token in chat.",
    "paste": "Send the HTTPS URL of one paste you own or are authorized to audit. Only supported paste hosts are accepted; results contain redacted indicators, not paste contents.",
    "waf": "Send a public domain you own or are authorized to assess. This checks normal response headers only; it does not send attack payloads.",
    "port": "Send a domain or IP you are explicitly authorized to scan. This actively checks a small common-port list and is available only to configured bot admins.",
    "email": "Send an email address you own or are authorized to assess. This checks public mail DNS and a public Gravatar profile match (display name, profile link, and photos only); it does not query breach data or account services.",
    "peak": "Send a public domain you own or are authorized to assess for a passive aggregate summary only. This does not target or profile private individuals.",
    "whois": "Send a domain name for public RDAP registration metadata. Registrant contact details are omitted.",
    "ct": "Send a public domain for certificate-transparency log metadata.",
    "ipinfo": "Send a public IP address for coarse network metadata (such as ASN and country/region). It is sent to FreeIPAPI; private or local addresses are not supported. This does not locate a person or device.",
    "urlinfo": "Send one public HTTPS URL for page metadata only. The bot does not submit forms, follow login flows, or retrieve private content.",
    "location": "Send a public IP for an approximate network map, an international phone number for static region metadata, or a 14/15-digit IMEI for local structure decoding. Public IPs are sent to FreeIPAPI over HTTPS. OpenStreetMap receives map-tile requests for the approximate map area; phone numbers and IMEIs themselves are not sent to those services. This does not track or locate a handset.",
    "shareloc": "To share your own one-time location, use Telegram’s attachment/location control and choose a one-time (not live) location. Coordinates are used only to create an OpenStreetMap pin link and are not stored or forwarded. Live location is not accepted.",
}

COMMANDS = {
    "domain": "domain",
    "phone": "phone",
    "username": "username",
    "telegram": "telegram",
    "github": "github",
    "paste": "paste",
    "waf": "waf",
    "port": "port",
    "email": "email",
    "peak": "peak",
    "whois": "whois",
    "ct": "ct",
    "ipinfo": "ipinfo",
    "urlinfo": "urlinfo",
    "location": "location",
    "shareloc": "shareloc",
}

BOT_COMMANDS = [
    BotCommand("start", "Open the two-page tool menu"),
    BotCommand("menu", "Show the tool menu"),
    BotCommand("help", "Show commands and safe-use notes"),
    BotCommand("domain", "Passive DNS, TLS and header audit"),
    BotCommand("phone", "Static phone-number metadata only"),
    BotCommand("username", "Check public username URLs"),
    BotCommand("telegram", "Read public Telegram page metadata"),
    BotCommand("github", "Audit one authorized GitHub repo"),
    BotCommand("paste", "Audit one authorized paste URL"),
    BotCommand("waf", "Check standard WAF response headers"),
    BotCommand("port", "Scan common ports on your authorized host"),
    BotCommand("email", "Email DNS and public Gravatar metadata"),
    BotCommand("peak", "Passive aggregate public-source summary"),
    BotCommand("whois", "Look up public RDAP registration metadata"),
    BotCommand("ct", "Check certificate-transparency metadata"),
    BotCommand("ipinfo", "View coarse public IP network metadata"),
    BotCommand("location", "Map approximate IP or phone region; decode IMEI only"),
    BotCommand("urlinfo", "Inspect public HTTPS page metadata"),
    BotCommand("shareloc", "Share a volunteered one-time location"),
    BotCommand("cancel", "Cancel the current prompt"),
]


async def is_subscribed(user_id: int, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not config.FORCED_CHANNEL_ID:
        return True
    try:
        member = await context.bot.get_chat_member(config.FORCED_CHANNEL_ID, user_id)
        return member.status in {"member", "administrator", "creator"}
    except TelegramError:
        return False


async def enforce_join(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    user = update.effective_user
    message = update.effective_message
    if user is None or message is None:
        return False
    if await is_subscribed(user.id, context):
        return True

    channel = config.FORCED_CHANNEL_ID or ""
    keyboard = None
    if channel.startswith("@"):
        keyboard = InlineKeyboardMarkup([[
            InlineKeyboardButton("Join channel", url=f"https://t.me/{channel[1:]}")
        ]])
    await message.reply_text(
        "Please join the required channel before using the bot.",
        reply_markup=keyboard,
    )
    return False


def menu_markup(page: int, user_id: int):
    rows = [list(row) for row in MENU_PAGES[page]]
    if user_id not in config.ADMIN_IDS:
        rows = [[label for label in row if label != "🔌 Authorized Port Scan"] for row in rows]
        rows = [row for row in rows if row]
    return ReplyKeyboardMarkup(
        rows,
        resize_keyboard=True,
        is_persistent=True,
        input_field_placeholder="Choose a tool or type a command…",
    )


async def show_menu(update: Update, context: ContextTypes.DEFAULT_TYPE, page=0):
    context.user_data.pop("awaiting", None)
    page = max(0, min(page, len(MENU_PAGES) - 1))
    context.user_data["menu_page"] = page
    user_id = update.effective_user.id
    text = (
        "RECON SYX · PUBLIC-SOURCE OSINT\n\n"
        "Choose a tool below or use /help for commands. Use only public information and assets you own or are authorized to assess.\n\n"
        f"Menu page {page + 1}/{len(MENU_PAGES)}"
    )
    message = update.effective_message
    image = await database.get_image("start") if page == 0 else None
    if image and update.message is not None:
        await message.reply_photo(
            photo=image,
            caption=text,
            reply_markup=menu_markup(page, user_id),
        )
    else:
        await message.reply_text(text, reply_markup=menu_markup(page, user_id))


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await enforce_join(update, context):
        await show_menu(update, context, 0)


async def menu(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await enforce_join(update, context):
        await show_menu(update, context, 0)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await enforce_join(update, context):
        return
    text = (
        "Available commands\n"
        "/domain example.com — passive DNS, TLS certificate and HTTP security-header audit\n"
        "/phone +14155552671 — static numbering metadata only\n"
        "/username your_handle — public URL-presence checks\n"
        "/telegram public_handle — public t.me page metadata\n"
        "/github owner/repository — redacted secret-pattern audit of one repository\n"
        "/paste https://pastebin.com/ID — redacted audit of one authorized paste URL\n"
        "/waf example.com — passive response-header fingerprint\n"
        "/port example.com — admin-only common-port scan of an authorized host\n"
        "/email you@example.com — email-domain DNS checks plus limited public Gravatar profile metadata\n"
        "/peak example.com — passive aggregate public-source summary\n"
        "/whois example.com — public RDAP registration metadata\n"
        "/ct example.com — public certificate-transparency metadata\n"
        "/ipinfo 8.8.8.8 — coarse public IP network metadata\n"
        "/location 8.8.8.8 — approximate IP map, phone-region map, or IMEI structure report\n"
        "/urlinfo https://example.com/ — public HTTPS page metadata\n"
        "/shareloc — share your own one-time Telegram location in a private chat for an OSM pin link\n"
        "/cancel — cancel the current prompt\n\n"
        "GitHub setup: store a dedicated fine-grained, read-only token in Railway as GITHUB_TOKEN and restrict it to repositories you own or are authorized to audit. Never paste a token into Telegram. The report redacts matched values; rotate any real credential found.\n\n"
        "Number Info does not reveal subscriber identity or live location. Location Visualizer returns only approximate public-IP network geography, static phone numbering-region metadata with an illustrative country-center map for supported countries, or a local IMEI structure/check-digit report; it does not access carrier location systems, query an IMEI/device database, or track a handset. IPs are sent to FreeIPAPI for coarse location data. Email Audit checks public mail DNS and a Gravatar profile by email hash; it returns only a public display name, profile URL, and photo links, while omitting Gravatar location and linked email addresses. It does not query breach data. Paste Audit accepts a single supported paste URL, not broad leak searches. Shareloc accepts only your own user-volunteered one-time location in a private chat; live location is rejected and the coordinates are not stored or forwarded. The bot does not provide phone-number discovery, covert live location/device tracking, account takeover, or spam/bombing."
    )
    await update.effective_message.reply_text(text)


async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.pop("awaiting", None)
    await update.effective_message.reply_text(
        "Cancelled. Use /menu to choose another tool.",
        reply_markup=menu_markup(context.user_data.get("menu_page", 0), update.effective_user.id),
    )


async def module_command(update: Update, context: ContextTypes.DEFAULT_TYPE, state: str):
    if not await enforce_join(update, context):
        return
    if state == "port" and update.effective_user.id not in config.ADMIN_IDS:
        await update.effective_message.reply_text("Port scans are restricted to configured bot admins.")
        return
    if state == "shareloc":
        if update.effective_chat.type != "private":
            await update.effective_message.reply_text("For privacy, use /shareloc in a private chat with this bot.")
            return
        context.user_data["awaiting"] = state
        await update.effective_message.reply_text(PROMPTS[state])
        return
    args = getattr(context, "args", []) or []
    if args:
        await execute_scan(update, context, state, " ".join(args))
    else:
        context.user_data["awaiting"] = state
        await update.effective_message.reply_text(PROMPTS[state])


async def handle_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await enforce_join(update, context):
        return
    message = update.effective_message
    if message is None or not message.text:
        return
    text = message.text.strip()

    if text == "➡️ Next Page":
        await show_menu(update, context, 1)
        return
    if text == "⬅️ Previous Page":
        await show_menu(update, context, 0)
        return
    if text == "❔ Help":
        await help_command(update, context)
        return
    if text == "✖️ Cancel":
        await cancel(update, context)
        return
    if text in MENU_ACTIONS:
        state = MENU_ACTIONS[text]
        if state == "port" and update.effective_user.id not in config.ADMIN_IDS:
            await message.reply_text("Port scans are restricted to configured bot admins.")
            return
        if state == "shareloc" and update.effective_chat.type != "private":
            await message.reply_text("For privacy, use /shareloc in a private chat with this bot.")
            return
        context.user_data["awaiting"] = state
        await message.reply_text(PROMPTS[state])
        return

    state = context.user_data.get("awaiting")
    if state == "shareloc":
        await message.reply_text(PROMPTS["shareloc"])
        return
    if not state:
        await message.reply_text("Choose a tool from the menu or use /help to see commands.")
        return
    await execute_scan(update, context, state, text)


async def execute_scan(update: Update, context: ContextTypes.DEFAULT_TYPE, state: str, text: str):
    if len(text) > 500:
        await update.effective_message.reply_text("Input is too long. Please send a shorter target.")
        context.user_data.pop("awaiting", None)
        return
    if state == "port" and update.effective_user.id not in config.ADMIN_IDS:
        await update.effective_message.reply_text("Port scans are restricted to configured bot admins.")
        context.user_data.pop("awaiting", None)
        return
    if context.user_data.get("scan_active"):
        await update.effective_message.reply_text("A check is already running for you. Please wait for its report.")
        return
    now = time.monotonic()
    elapsed = now - context.user_data.get("last_scan_at", 0.0)
    if elapsed < 4:
        await update.effective_message.reply_text("Please wait a few seconds before starting another check.")
        context.user_data.pop("awaiting", None)
        return
    context.user_data["last_scan_at"] = now
    context.user_data["scan_active"] = True

    status_msg = await update.effective_message.reply_text("Working on it…")
    file_path = None
    map_path = None
    try:
        if state == "domain":
            file_path = await engine.run_deep_domain_audit(text)
        elif state == "phone":
            file_path = await engine.run_phone_tracker(text)
        elif state == "username":
            file_path = await engine.run_username_enumerator(text)
        elif state == "telegram":
            file_path = await engine.run_telegram_tracker(text)
        elif state == "github":
            file_path = await engine.run_github_hunter(text)
        elif state == "paste":
            file_path = await engine.run_paste_scraper(text)
        elif state == "waf":
            file_path = await engine.run_waf_fingerprinter(text)
        elif state == "port":
            file_path = await engine.run_port_scanner(text)
        elif state == "email":
            file_path = await engine.run_email_audit(text)
        elif state == "peak":
            file_path = await engine.run_peak_passive(text)
        elif state == "whois":
            file_path = await engine.run_rdap_lookup(text)
        elif state == "ct":
            file_path = await engine.run_ct_lookup(text)
        elif state == "ipinfo":
            file_path = await engine.run_ip_info(text)
        elif state == "urlinfo":
            file_path = await engine.run_url_info(text)
        elif state == "location":
            file_path, map_path = await engine.run_location_visualizer(text)

        if file_path and os.path.isfile(file_path):
            await status_msg.edit_text("Done. Sending the report…")
            if map_path and os.path.isfile(map_path):
                with open(map_path, "rb") as map_image:
                    await update.effective_message.reply_photo(
                        photo=map_image,
                        caption="Approximate map only; not a person's or device's location. © OpenStreetMap contributors.",
                    )
            with open(file_path, "rb") as report:
                await update.effective_message.reply_document(
                    document=report,
                    filename=os.path.basename(file_path),
                )
        else:
            await status_msg.edit_text("No report was produced. Check the target and try again.")
    except (ValueError, RuntimeError) as exc:
        await status_msg.edit_text(str(exc)[:350])
    except Exception as exc:
        logger.exception("OSINT module failed: %s", state)
        await status_msg.edit_text(
            f"The {state} check failed ({type(exc).__name__}). Check the target or service configuration, then retry."
        )
    finally:
        if file_path and os.path.isfile(file_path):
            try:
                os.remove(file_path)
            except OSError:
                logger.warning("Could not remove temporary report file")
        if map_path and os.path.isfile(map_path):
            try:
                os.remove(map_path)
            except OSError:
                logger.warning("Could not remove temporary map file")
        context.user_data.pop("awaiting", None)
        context.user_data.pop("scan_active", None)


async def handle_location(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Accept only a user's volunteered one-time location while prompted for shareloc."""
    if not await enforce_join(update, context):
        return
    message = update.effective_message
    location = message.location if message else None
    if location is None or context.user_data.get("awaiting") != "shareloc":
        return
    if update.effective_chat.type != "private":
        await message.reply_text("For privacy, one-time location sharing is available only in a private chat with this bot.")
        context.user_data.pop("awaiting", None)
        return
    if getattr(location, "live_period", None) is not None:
        await message.reply_text(
            "Live location is not accepted. Please share a one-time location using Telegram’s location attachment."
        )
        return
    context.user_data.pop("awaiting", None)
    await message.reply_text(
        f"One-time location received. Open the pin in OpenStreetMap: https://www.openstreetmap.org/?mlat={location.latitude:.6f}&mlon={location.longitude:.6f}#map=16/{location.latitude:.6f}/{location.longitude:.6f}\n\n"
        "The coordinates were used only to create this link and were not stored or forwarded."
    )


async def set_image_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_user.id not in config.ADMIN_IDS:
        return
    message = update.effective_message
    if not message.reply_to_message or not message.reply_to_message.photo:
        await message.reply_text("Reply to an image with /setimage start")
        return
    if not context.args:
        await message.reply_text("Usage: /setimage start")
        return
    await database.set_image(context.args[0], message.reply_to_message.photo[-1].file_id)
    await message.reply_text(f"Image saved for {context.args[0]}.")


async def web_server():
    web_app = web.Application()
    web_app.router.add_get("/", lambda request: web.Response(text="Recon Syx Online."))
    runner = web.AppRunner(web_app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.WEBHOOK_PORT)
    await site.start()
    return runner


def register_handlers(application: Application):
    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("menu", menu))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("cancel", cancel))
    application.add_handler(CommandHandler("setimage", set_image_cmd))
    for command, state in COMMANDS.items():
        application.add_handler(CommandHandler(command, module_command_router(state)))
    application.add_handler(MessageHandler(filters.LOCATION, handle_location))
    application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_input))


def module_command_router(state: str):
    async def callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
        await module_command(update, context, state)
    return callback


def main():
    # Keep direct `python bot.py` launches on the same supported lifecycle as Railway.
    asyncio.run(railway_run())


async def railway_run():
    from railway_start import run
    await run()


if __name__ == "__main__":
    main()
