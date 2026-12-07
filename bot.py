"""Telegram interface for public-source research and authorized asset checks."""
import asyncio
import logging
import os
import re
import secrets
import time
from urllib.parse import urlparse

from aiohttp import web
from telegram import (
    BotCommand,
    BotCommandScopeChat,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    ReplyKeyboardMarkup,
    Update,
)
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    ApplicationHandlerStop,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    TypeHandler,
    filters,
)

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
        ["🆘 Support"],
    ],
    [
        ["✉️ Email Audit", "📊 Passive Peak"],
        ["🪪 WHOIS / RDAP", "📜 Certificate Transparency"],
        ["🌐 IP Network Info", "🔗 HTTPS URL Info"],
        ["🗺 Location Visualizer", "📍 Share One-Time Location"],
        ["⬅️ Previous Page", "✖️ Cancel"],
        ["🆘 Support"],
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
    "sherlock": "Send one username from OSINT_TEST_USERNAMES. Private admin self-tests only; results are filtered to profile URLs.",
    "maigret": "Send one username from OSINT_TEST_USERNAMES. Private admin self-tests only; recursion is disabled and results are filtered.",
    "holehe": "Send one email from OSINT_TEST_EMAILS that you control. Private admin self-tests only; recovery-contact details are suppressed.",
    "ghunt": "Send one email from OSINT_TEST_EMAILS that you control. Requires your own GHunt creds.m on a private Railway Volume; no credentials in chat.",
    "h8mail": "Send one email from OSINT_TEST_EMAILS that you control. Requires a protected H8MAIL_CONFIG_PATH; passwords and raw breach output are suppressed.",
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
    "sherlock": "sherlock",
    "maigret": "maigret",
    "holehe": "holehe",
    "ghunt": "ghunt",
    "h8mail": "h8mail",
}

EXPERIMENTAL_STATES = {"sherlock", "maigret", "holehe", "ghunt", "h8mail"}

BOT_COMMANDS = [
    BotCommand("start", "Open the two-page tool menu"),
    BotCommand("menu", "Show the tool menu"),
    BotCommand("help", "Show commands and safe-use notes"),
    BotCommand("support", "Contact the configured bot owner or support channel"),
    BotCommand("domain", "Passive DNS, TLS and header audit"),
    BotCommand("phone", "Static phone-number metadata only"),
    BotCommand("username", "Check public username URLs"),
    BotCommand("telegram", "Read public Telegram page metadata"),
    BotCommand("github", "Audit one authorized GitHub repo"),
    BotCommand("paste", "Audit one authorized paste URL"),
    BotCommand("waf", "Check standard WAF response headers"),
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

ADMIN_ONLY_BOT_COMMANDS = [
    BotCommand("port", "Admin-only common-port scan for authorized hosts"),
    BotCommand("admin", "Open the private administrator panel"),
    BotCommand("adminusers", "List recent users"),
    BotCommand("broadcast", "Prepare a confirmed broadcast"),
    BotCommand("forcejoin", "Manage required channel membership"),
]

EXPERIMENTAL_BOT_COMMANDS = [
    BotCommand("sherlock", "Private self-test: username profile URLs"),
    BotCommand("maigret", "Private self-test: username profile URLs"),
    BotCommand("holehe", "Private self-test: email service indicators"),
    BotCommand("ghunt", "Private self-test: limited Google indicators"),
    BotCommand("h8mail", "Private self-test: provider/count indicators"),
]


def admin_bot_commands() -> list[BotCommand]:
    commands = [*BOT_COMMANDS, *ADMIN_ONLY_BOT_COMMANDS]
    if config.EXPERIMENTAL_OSINT_TEST_MODE:
        commands.extend(EXPERIMENTAL_BOT_COMMANDS)
    return commands


async def set_private_command_menu(application: Application, user_id: int, is_admin: bool):
    """Set command suggestions only for this user's private bot chat."""
    commands = admin_bot_commands() if is_admin else BOT_COMMANDS
    try:
        await application.bot.set_my_commands(
            commands,
            scope=BotCommandScopeChat(chat_id=user_id),
        )
    except TelegramError:
        logger.exception("Could not update command suggestions for user %s", user_id)


async def sync_admin_command_menus(application: Application):
    """Publish admin-only suggestions to current admins' private chats."""
    for user_id in sorted(await current_admin_ids()):
        await set_private_command_menu(application, user_id, True)


async def is_subscribed(user_id: int, context: ContextTypes.DEFAULT_TYPE) -> bool:
    channel_id = await get_force_join_channel()
    if not channel_id:
        return True
    try:
        member = await context.bot.get_chat_member(channel_id, user_id)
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

    channel = await get_force_join_channel()
    keyboard = None
    if channel.startswith("@"):
        keyboard = InlineKeyboardMarkup([[
            InlineKeyboardButton("Join channel", url=f"https://t.me/{channel[1:]}")
        ]])
    else:
        invite_link = await get_force_join_invite()
        if invite_link:
            keyboard = InlineKeyboardMarkup([[
                InlineKeyboardButton("Join channel", url=invite_link)
            ]])
    await message.reply_text(
        "Please join the required channel before using the bot.",
        reply_markup=keyboard,
    )
    return False


async def current_admin_ids() -> set[int]:
    return set(config.ADMIN_IDS) | await database.get_dynamic_admin_ids()


async def is_admin_user(user_id: int | None) -> bool:
    return user_id is not None and user_id in await current_admin_ids()


async def get_force_join_channel() -> str:
    configured = await database.get_setting("force_join_channel")
    return configured if configured is not None else (config.FORCED_CHANNEL_ID or "")


async def get_force_join_invite() -> str:
    return (await database.get_setting("force_join_invite")) or ""


async def track_and_gate(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Record every Telegram user and stop all handlers for persistently banned users."""
    user = update.effective_user
    if user is None or user.is_bot:
        return
    try:
        await database.track_user(user.id, user.username, user.first_name)
        if await database.is_user_banned(user.id):
            query = update.callback_query
            if query is not None:
                await query.answer("Your access to this bot is restricted.", show_alert=True)
            elif update.effective_message is not None:
                await update.effective_message.reply_text("Your access to this bot is restricted.")
            raise ApplicationHandlerStop
    except ApplicationHandlerStop:
        raise
    except Exception:
        logger.exception("Unable to record or check Telegram user access")


def menu_markup(page: int, user_id: int, is_admin: bool = False):
    rows = [list(row) for row in MENU_PAGES[page]]
    if not is_admin:
        rows = [[label for label in row if label != "🔌 Authorized Port Scan"] for row in rows]
        rows = [row for row in rows if row]
    else:
        rows.append(["🛠 Admin Panel"])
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
    admin = await is_admin_user(user_id)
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
            reply_markup=menu_markup(page, user_id, admin),
        )
    else:
        await message.reply_text(text, reply_markup=menu_markup(page, user_id, admin))


def support_markup():
    """Return a Telegram contact button only for a configured Telegram URL."""
    url = config.SUPPORT_URL
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() not in {"t.me", "www.t.me", "telegram.me"}
        or not parsed.path.strip("/")
    ):
        return None
    return InlineKeyboardMarkup([[
        InlineKeyboardButton("Open Telegram support", url=url)
    ]])


async def support_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await enforce_join(update, context):
        return
    markup = support_markup()
    if markup is None:
        await update.effective_message.reply_text(
            "Support is not configured yet. The bot operator must set SUPPORT_URL in Railway Variables to a valid HTTPS Telegram profile or channel link."
        )
        return
    await update.effective_message.reply_text("Contact the bot owner or support channel:", reply_markup=markup)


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
        "/email you@example.com — email-domain DNS checks plus limited public Gravatar profile metadata\n"
        "/peak example.com — passive aggregate public-source summary\n"
        "/whois example.com — public RDAP registration metadata\n"
        "/ct example.com — public certificate-transparency metadata\n"
        "/ipinfo 8.8.8.8 — coarse public IP network metadata\n"
        "/location 8.8.8.8 — approximate IP map, phone-region map, or IMEI structure report\n"
        "/urlinfo https://example.com/ — public HTTPS page metadata\n"
        "/shareloc — share your own one-time Telegram location in a private chat for an OSM pin link\n"
        "/support — contact the configured bot owner or support channel\n"
        "/cancel — cancel the current prompt\n\n"
        "GitHub setup: store a dedicated fine-grained, read-only token in Railway as GITHUB_TOKEN and restrict it to repositories you own or are authorized to audit. Never paste a token into Telegram. The report redacts matched values; rotate any real credential found.\n\n"
        "Number Info does not reveal subscriber identity or live location. Location Visualizer returns only approximate public-IP network geography, static phone numbering-region metadata with an illustrative country-center map for supported countries, or a local IMEI structure/check-digit report; it does not access carrier location systems, query an IMEI/device database, or track a handset. IPs are sent to FreeIPAPI for coarse location data. Email Audit checks public mail DNS and a Gravatar profile by email hash; it returns only a public display name, profile URL, and photo links, while omitting Gravatar location and linked email addresses. It does not query breach data. Paste Audit accepts a single supported paste URL, not broad leak searches. Shareloc accepts only your own user-volunteered one-time location in a private chat; live location is rejected and the coordinates are not stored or forwarded. The bot does not provide phone-number discovery, covert live location/device tracking, account takeover, or spam/bombing."
    )
    await update.effective_message.reply_text(text)
    if await is_admin_user(update.effective_user.id):
        await update.effective_message.reply_text(
            "Admin shortcuts: /port scans an authorized public host; /admin opens the panel; "
            "/adminusers lists recent users; "
            "/broadcast starts a preview-and-confirm broadcast; /forcejoin manages channel membership."
        )
        test_state = "enabled" if config.EXPERIMENTAL_OSINT_TEST_MODE else "disabled"
        await update.effective_message.reply_text(
            f"Private experimental tools are {test_state}. Commands: /sherlock, /maigret, /holehe, /ghunt, /h8mail. "
            "They require exact self-test identifiers in OSINT_TEST_USERNAMES or OSINT_TEST_EMAILS."
        )


async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.pop("awaiting", None)
    context.user_data.pop("admin_action", None)
    context.user_data.pop("pending_broadcasts", None)
    await update.effective_message.reply_text(
        "Cancelled. Use /menu to choose another tool.",
        reply_markup=menu_markup(
            context.user_data.get("menu_page", 0),
            update.effective_user.id,
            await is_admin_user(update.effective_user.id),
        ),
    )


async def module_command(update: Update, context: ContextTypes.DEFAULT_TYPE, state: str):
    if not await enforce_join(update, context):
        return
    if state in EXPERIMENTAL_STATES and not await allow_experimental_tool(update):
        return
    if state == "port" and not await is_admin_user(update.effective_user.id):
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


async def allow_experimental_tool(update: Update) -> bool:
    """Gate experimental scans to configured admins in private chats only."""
    if update.effective_chat is None or update.effective_chat.type != "private":
        await update.effective_message.reply_text("Experimental OSINT tests are available only in a private chat with the bot.")
        return False
    if update.effective_user is None or not await is_admin_user(update.effective_user.id):
        await update.effective_message.reply_text("Experimental OSINT tests are restricted to configured bot admins.")
        return False
    if not config.EXPERIMENTAL_OSINT_TEST_MODE:
        await update.effective_message.reply_text("Experimental OSINT tests are disabled. Enable them only on a private test deployment.")
        return False
    return True


async def handle_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.effective_message
    if message is None or not message.text:
        return
    text = message.text.strip()

    if context.user_data.get("admin_action") and await handle_admin_text(update, context, text):
        return

    if not await enforce_join(update, context):
        return

    if text == "🛠 Admin Panel":
        await admin_command(update, context)
        return

    if text == "➡️ Next Page":
        await show_menu(update, context, 1)
        return
    if text == "⬅️ Previous Page":
        await show_menu(update, context, 0)
        return
    if text == "❔ Help":
        await help_command(update, context)
        return
    if text == "🆘 Support":
        await support_command(update, context)
        return
    if text == "✖️ Cancel":
        await cancel(update, context)
        return
    if text in MENU_ACTIONS:
        state = MENU_ACTIONS[text]
        if state == "port" and not await is_admin_user(update.effective_user.id):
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
    if state in EXPERIMENTAL_STATES and not await allow_experimental_tool(update):
        context.user_data.pop("awaiting", None)
        return
    if state == "port" and not await is_admin_user(update.effective_user.id):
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
    try:
        await database.record_scan(update.effective_user.id, state)
    except Exception:
        logger.exception("Unable to record scan statistics")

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
        elif state in EXPERIMENTAL_STATES:
            file_path = await engine.run_experimental_osint(state, text)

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


def admin_panel_markup():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("Bot statistics", callback_data="admin:stats")],
        [InlineKeyboardButton("Ban / unban users", callback_data="admin:users")],
        [InlineKeyboardButton("Broadcast", callback_data="admin:broadcast")],
        [InlineKeyboardButton("Force-join settings", callback_data="admin:force")],
        [InlineKeyboardButton("Admin list / manage", callback_data="admin:admins")],
    ])


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin_user(update.effective_user.id):
        await update.effective_message.reply_text("This command is restricted to bot administrators.")
        return
    if update.effective_chat.type != "private":
        await update.effective_message.reply_text("For security, open /admin in a private chat with the bot.")
        return
    context.user_data.pop("admin_action", None)
    await update.effective_message.reply_text(
        "RECON SYX · ADMIN PANEL\nChoose an administration area:",
        reply_markup=admin_panel_markup(),
    )


async def broadcast_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin_user(update.effective_user.id):
        await update.effective_message.reply_text("This command is restricted to bot administrators.")
        return
    if update.effective_chat.type != "private":
        await update.effective_message.reply_text("For security, use /broadcast in a private chat with the bot.")
        return
    context.user_data["admin_action"] = "broadcast"
    await update.effective_message.reply_text(
        "Send the broadcast text. The bot will show a preview and wait for a separate Confirm click before sending. Use /cancel to exit."
    )


async def forcejoin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin_user(update.effective_user.id):
        await update.effective_message.reply_text("This command is restricted to bot administrators.")
        return
    if update.effective_chat.type != "private":
        await update.effective_message.reply_text("For security, use /forcejoin in a private chat with the bot.")
        return
    channel = await get_force_join_channel()
    invite = await get_force_join_invite()
    await update.effective_message.reply_text(
        f"FORCE-JOIN SETTINGS\nRequired channel: {channel or 'off'}\nInvite URL: {invite or 'not set'}",
        reply_markup=InlineKeyboardMarkup([
            [InlineKeyboardButton("Set / change channel", callback_data="admin:setjoin")],
            [InlineKeyboardButton("Set invite URL", callback_data="admin:setinvite")],
            [InlineKeyboardButton("Disable force-join", callback_data="admin:disablejoin")],
            [InlineKeyboardButton("Admin panel", callback_data="admin:home")],
        ]),
    )


async def admin_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if not await is_admin_user(update.effective_user.id):
        await query.answer("Administrator access required.", show_alert=True)
        return
    if update.effective_chat.type != "private":
        await query.answer("Use the admin panel in a private chat.", show_alert=True)
        return
    await query.answer()
    _, action, *callback_args = query.data.split(":")
    broadcast_token = callback_args[0] if callback_args else None

    if action == "home":
        context.user_data.pop("admin_action", None)
        await query.edit_message_text("RECON SYX · ADMIN PANEL\nChoose an administration area:", reply_markup=admin_panel_markup())
    elif action == "stats":
        stats = await database.get_user_stats()
        now = await current_admin_ids()
        channel = await get_force_join_channel()
        scans = await database.get_scan_stats()
        text = (
            "BOT STATISTICS\n\n"
            f"Registered users: {stats['total_users']}\n"
            f"Not banned: {stats['active_users']}\n"
            f"Banned: {stats['banned_users']}\n"
            f"Seen in the last 24 hours: {stats['active_24h']}\n"
            f"Administrators: {len(now)}\n"
            f"Recorded scans (all time): {scans['total_scans']}\n"
            f"Recorded scans (last 24 hours): {scans['scans_24h']}\n"
            f"Force-join: {channel if channel else 'off'}"
        )
        await query.edit_message_text(text, reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("Back", callback_data="admin:home")]]))
    elif action == "users":
        await query.edit_message_text(
            "USER MANAGEMENT\nChoose an action. Use a Telegram numeric user ID.\n\nRecent users can be inspected with /adminusers.",
            reply_markup=InlineKeyboardMarkup([
                [InlineKeyboardButton("Ban user", callback_data="admin:ban")],
                [InlineKeyboardButton("Unban user", callback_data="admin:unban")],
                [InlineKeyboardButton("Back", callback_data="admin:home")],
            ]),
        )
    elif action in {"ban", "unban", "addadmin", "removeadmin", "setjoin", "setinvite", "broadcast"}:
        prompts = {
            "ban": "Send the numeric Telegram user ID to ban. Optional: add a reason after the ID.",
            "unban": "Send the numeric Telegram user ID to unban.",
            "addadmin": "Send the numeric Telegram user ID to add as an administrator.",
            "removeadmin": "Send the numeric Telegram user ID to remove from the dynamic admin list.",
            "setjoin": "Send a public channel username (for example @mychannel) or numeric channel ID (usually -100…). The bot must be an administrator there.",
            "setinvite": "Send the channel invite URL to show on the join prompt, or send `none` to remove the invite button.",
            "broadcast": "Send the broadcast text. It will be shown as a preview and will not be sent until you press Confirm.",
        }
        context.user_data["admin_action"] = action
        await query.edit_message_text(prompts[action] + "\n\nUse /cancel to exit.")
    elif action == "force":
        channel = await get_force_join_channel()
        invite = await get_force_join_invite()
        await query.edit_message_text(
            f"FORCE-JOIN SETTINGS\nRequired channel: {channel or 'off'}\nInvite URL: {invite or 'not set'}",
            reply_markup=InlineKeyboardMarkup([
                [InlineKeyboardButton("Set / change channel", callback_data="admin:setjoin")],
                [InlineKeyboardButton("Set invite URL", callback_data="admin:setinvite")],
                [InlineKeyboardButton("Disable force-join", callback_data="admin:disablejoin")],
                [InlineKeyboardButton("Back", callback_data="admin:home")],
            ]),
        )
    elif action == "disablejoin":
        await database.set_setting("force_join_channel", "")
        await database.set_setting("force_join_invite", "")
        await query.edit_message_text("Force-join is now disabled by the admin-panel override.", reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("Back", callback_data="admin:home")]]))
    elif action == "admins":
        dynamic = await database.list_admin_ids()
        env_admins = sorted(set(config.ADMIN_IDS))
        text = (
            "ADMINISTRATORS\n\n"
            "Protected Railway ADMIN_IDS (cannot be removed here):\n"
            + (", ".join(map(str, env_admins)) if env_admins else "None configured")
            + "\n\nDynamic admins (managed here):\n"
            + (", ".join(map(str, dynamic)) if dynamic else "None")
        )
        await query.edit_message_text(
            text,
            reply_markup=InlineKeyboardMarkup([
                [InlineKeyboardButton("Add admin", callback_data="admin:addadmin")],
                [InlineKeyboardButton("Remove admin", callback_data="admin:removeadmin")],
                [InlineKeyboardButton("Back", callback_data="admin:home")],
            ]),
        )
    elif action == "broadcast_cancel":
        pending = context.user_data.get("pending_broadcasts", {})
        pending.pop(broadcast_token, None)
        await query.edit_message_text("Broadcast cancelled.", reply_markup=admin_panel_markup())
    elif action == "broadcast_confirm":
        pending = context.user_data.get("pending_broadcasts", {})
        text = pending.pop(broadcast_token, None)
        if not text:
            await query.edit_message_text("There is no pending broadcast.", reply_markup=admin_panel_markup())
            return
        recipients = await database.get_broadcast_user_ids()
        sent = failed = 0
        await query.edit_message_text(f"Broadcast in progress to {len(recipients)} unbanned registered users…")
        for user_id in recipients:
            try:
                await context.bot.send_message(chat_id=user_id, text=text)
                sent += 1
                await asyncio.sleep(0.04)
            except TelegramError:
                failed += 1
        await query.message.reply_text(
            f"Broadcast finished. Delivered: {sent}. Failed or unreachable: {failed}.",
            reply_markup=admin_panel_markup(),
        )


async def handle_admin_text(update: Update, context: ContextTypes.DEFAULT_TYPE, text: str) -> bool:
    action = context.user_data.get("admin_action")
    if not action:
        return False
    if not await is_admin_user(update.effective_user.id) or update.effective_chat.type != "private":
        context.user_data.pop("admin_action", None)
        await update.effective_message.reply_text("Administrator access required in a private chat.")
        return True

    if action == "broadcast":
        if not text or len(text) > 4000:
            await update.effective_message.reply_text("Broadcast text must be between 1 and 4000 characters. Send it again or use /cancel.")
            return True
        context.user_data.pop("admin_action", None)
        token = secrets.token_urlsafe(9)
        context.user_data.setdefault("pending_broadcasts", {})[token] = text
        recipient_count = len(await database.get_broadcast_user_ids())
        await update.effective_message.reply_text(
            f"BROADCAST PREVIEW — not sent yet\nCurrently eligible recipients: {recipient_count}\n\n" + text,
            reply_markup=InlineKeyboardMarkup([[
                InlineKeyboardButton("Confirm and send", callback_data=f"admin:broadcast_confirm:{token}"),
                InlineKeyboardButton("Cancel", callback_data=f"admin:broadcast_cancel:{token}"),
            ]]),
        )
        return True

    context.user_data.pop("admin_action", None)
    parts = text.split(maxsplit=1)
    try:
        if action in {"ban", "unban", "addadmin", "removeadmin"}:
            user_id = int(parts[0])
            if user_id <= 0:
                raise ValueError
            if action == "ban":
                if await is_admin_user(user_id):
                    await update.effective_message.reply_text("Administrators cannot be banned from this panel.")
                    return True
                reason = parts[1][:250] if len(parts) > 1 else None
                await database.set_user_ban(user_id, True, reason)
                await update.effective_message.reply_text(f"User {user_id} is banned.")
            elif action == "unban":
                await database.set_user_ban(user_id, False)
                await update.effective_message.reply_text(f"User {user_id} is unbanned.")
            elif action == "addadmin":
                await database.add_admin(user_id, update.effective_user.id)
                await set_private_command_menu(context.application, user_id, True)
                await update.effective_message.reply_text(f"User {user_id} is now a dynamic administrator.")
            else:
                dynamic_admins = await database.get_dynamic_admin_ids()
                if user_id in config.ADMIN_IDS:
                    await update.effective_message.reply_text("That admin is protected by Railway ADMIN_IDS and cannot be removed here.")
                elif user_id in dynamic_admins and not config.ADMIN_IDS and len(dynamic_admins) == 1:
                    await update.effective_message.reply_text("You cannot remove the last administrator. Add another admin or configure a protected Railway ADMIN_IDS first.")
                elif await database.remove_admin(user_id):
                    await set_private_command_menu(context.application, user_id, False)
                    await update.effective_message.reply_text(f"Dynamic administrator {user_id} removed.")
                else:
                    await update.effective_message.reply_text(f"{user_id} was not in the dynamic admin list.")
        elif action == "setjoin":
            channel = text.strip()
            valid = bool(re.fullmatch(r"@[A-Za-z0-9_]{5,32}", channel))
            if channel.startswith("-100"):
                valid = channel[1:].isdigit()
            if not valid:
                await update.effective_message.reply_text("Send a channel username such as @mychannel or a numeric Telegram channel ID.")
                context.user_data["admin_action"] = action
                return True
            await database.set_setting("force_join_channel", channel)
            await update.effective_message.reply_text("Force-join channel saved. Ensure the bot is an administrator in that channel.")
        elif action == "setinvite":
            invite = "" if text.casefold() == "none" else text.strip()
            parsed_invite = urlparse(invite) if invite else None
            if invite and (
                parsed_invite.scheme != "https"
                or parsed_invite.netloc.lower() not in {"t.me", "www.t.me", "telegram.me"}
                or not parsed_invite.path.strip("/")
            ):
                await update.effective_message.reply_text("Use an HTTPS Telegram invite link or send `none`.")
                context.user_data["admin_action"] = action
                return True
            await database.set_setting("force_join_invite", invite)
            await update.effective_message.reply_text("Force-join invite link updated.")
    except (ValueError, IndexError):
        await update.effective_message.reply_text("Please send a valid numeric Telegram user ID. The action was not applied.")
        context.user_data["admin_action"] = action
    return True


async def admin_users_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin_user(update.effective_user.id):
        return
    if update.effective_chat.type != "private":
        await update.effective_message.reply_text("For privacy, use /adminusers in a private chat with the bot.")
        return
    users = await database.get_recent_users(15)
    if not users:
        await update.effective_message.reply_text("No users have interacted with the bot yet.")
        return
    lines = ["RECENT USERS"]
    for user in users:
        label = f"@{user['username']}" if user.get("username") else (user.get("first_name") or "(no name)")
        status = "BANNED" if user.get("is_banned") else "active"
        lines.append(f"{user['user_id']} · {label} · {status}")
    await update.effective_message.reply_text("\n".join(lines))


async def set_image_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin_user(update.effective_user.id):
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
    application.add_handler(TypeHandler(Update, track_and_gate), group=-1)
    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("menu", menu))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("support", support_command))
    application.add_handler(CommandHandler("cancel", cancel))
    application.add_handler(CommandHandler("setimage", set_image_cmd))
    application.add_handler(CommandHandler("admin", admin_command))
    application.add_handler(CommandHandler("adminusers", admin_users_command))
    application.add_handler(CommandHandler("broadcast", broadcast_command))
    application.add_handler(CommandHandler("forcejoin", forcejoin_command))
    application.add_handler(CallbackQueryHandler(admin_callback, pattern=r"^admin:"))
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
