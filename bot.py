# language: Python, file: bot.py, target: Python 3.10+
# *dependencies: python-telegram-bot[job-queue]==20.7, aiohttp, aiosqlite*
import os
import asyncio
from aiohttp import web
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, ContextTypes, CallbackQueryHandler, MessageHandler, filters
from telegram.error import TelegramError

import config
import database
import engine

SMALL_CAPS = {
    'a': 'ᴀ', 'b': 'ʙ', 'c': 'ᴄ', 'd': 'ᴅ', 'e': 'ᴇ', 'f': 'ꜰ', 'g': 'ɢ', 'h': 'ʜ',
    'i': 'ɪ', 'j': 'ᴊ', 'k': 'ᴋ', 'l': 'ʟ', 'm': 'ᴍ', 'n': 'ɴ', 'o': 'ᴏ', 'p': 'ᴘ',
    'q': 'ǫ', 'r': 'ʀ', 's': 's', 't': 'ᴛ', 'u': 'ᴜ', 'v': 'ᴠ', 'w': 'ᴡ', 'x': 'x',
    'y': 'ʏ', 'z': 'ᴢ', ' ': ' '
}
def sc(text: str) -> str:
    return "".join(SMALL_CAPS.get(c.lower(), c) for c in text)

async def is_subscribed(user_id: int, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not config.FORCED_CHANNEL_ID:
        return True
    try:
        member = await context.bot.get_chat_member(config.FORCED_CHANNEL_ID, user_id)
        return member.status in ['member', 'administrator', 'creator']
    except TelegramError:
        return False

async def enforce_join(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not await is_subscribed(update.effective_user.id, context):
        kb = [[InlineKeyboardButton(sc("Join Channel"), url=f"https://t.me/{config.FORCED_CHANNEL_ID.replace('@', '')}")]]
        await update.message.reply_text(sc("Join the channel to access the bot."), reply_markup=InlineKeyboardMarkup(kb))
        return False
    return True

MAIN_KB = [
    [InlineKeyboardButton(sc("Domain Recon"), callback_data='cmd_domain'),
     InlineKeyboardButton(sc("Port Scanner"), callback_data='cmd_port')],
    [InlineKeyboardButton(sc("WAF Fingerprint"), callback_data='cmd_waf'),
     InlineKeyboardButton(sc("Telegram Track"), callback_data='cmd_telegram')],
    [InlineKeyboardButton(sc("Phone Tracker"), callback_data='cmd_phone'),
     InlineKeyboardButton(sc("Username Enum"), callback_data='cmd_username')],
    [InlineKeyboardButton(sc("Email Tracker"), callback_data='cmd_email'),
     InlineKeyboardButton(sc("GitHub Hunter"), callback_data='cmd_github')],
    [InlineKeyboardButton(sc("Paste Scraper"), callback_data='cmd_paste')]
]

PROMPTS = {
    'cmd_domain':   ("domain",   sc("Send the target domain (e.g., example.com).")),
    'cmd_port':     ("port",     sc("Send the target IP or domain.")),
    'cmd_waf':      ("waf",      sc("Send the target domain.")),
    'cmd_telegram': ("telegram", sc("Send the Telegram handle (e.g., @durov).")),
    'cmd_phone':    ("phone",    sc("Send the phone number in E.164 format (e.g., +1234567890).")),
    'cmd_username': ("username", sc("Send the username to enumerate.")),
    'cmd_email':    ("email",    sc("Send the target email address.")),
    'cmd_github':   ("github",   sc("Send token and repo as: TOKEN owner/repo")),
    'cmd_paste':    ("paste",    sc("Send the target domain or keyword."))
}

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await enforce_join(update, context):
        return
    img = await database.get_image("start")
    caption = sc("Recon Syx. Select a module.")
    if img:
        await update.message.reply_photo(photo=img, caption=caption, reply_markup=InlineKeyboardMarkup(MAIN_KB))
    else:
        await update.message.reply_text(caption, reply_markup=InlineKeyboardMarkup(MAIN_KB))

async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    if not await is_subscribed(query.from_user.id, context):
        kb = [[InlineKeyboardButton(sc("Join Channel"), url=f"https://t.me/{config.FORCED_CHANNEL_ID.replace('@', '')}")]]
        await query.message.reply_text(sc("Join the channel to use this tool."), reply_markup=InlineKeyboardMarkup(kb))
        return
    data = query.data
    if data == 'menu_back':
        await query.message.reply_text(sc("Recon Syx. Select a module."), reply_markup=InlineKeyboardMarkup(MAIN_KB))
        return
    if data in PROMPTS:
        state, prompt_text = PROMPTS[data]
        context.user_data['awaiting'] = state
        img = await database.get_image(data)
        if img:
            await query.message.reply_photo(photo=img, caption=prompt_text)
        else:
            await query.message.reply_text(prompt_text)

async def handle_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await enforce_join(update, context):
        return
    state = context.user_data.get('awaiting')
    if not state:
        return
    text = update.message.text.strip()
    status_msg = await update.message.reply_text(sc("Processing... please wait."))

    try:
        file_path = None
        if state == 'domain':
            file_path = await engine.run_domain_recon(text)
        elif state == 'port':
            file_path = await engine.run_port_scanner(text)
        elif state == 'waf':
            file_path = await engine.run_waf_fingerprinter(text)
        elif state == 'telegram':
            file_path = await engine.run_telegram_tracker(text)
        elif state == 'phone':
            file_path = await engine.run_phone_tracker(text)
        elif state == 'username':
            file_path = await engine.run_username_enumerator(text)
        elif state == 'email':
            file_path = await engine.run_email_tracker(text)
        elif state == 'github':
            parts = text.split(maxsplit=1)
            if len(parts) == 2:
                file_path = await engine.run_github_hunter(parts[0], parts[1])
            else:
                await status_msg.edit_text(sc("Invalid format. Use: TOKEN owner/repo"))
                context.user_data['awaiting'] = None
                return
        elif state == 'paste':
            file_path = await engine.run_paste_scraper(text)

        if file_path and os.path.exists(file_path):
            await status_msg.edit_text(sc("Scan complete. Sending report..."))
            with open(file_path, 'rb') as f:
                await update.message.reply_document(document=f, filename=os.path.basename(file_path))
            try:
                os.remove(file_path)
            except Exception:
                pass
        else:
            await status_msg.edit_text(sc("Scan complete. No file generated or target invalid."))
    except Exception as e:
        await status_msg.edit_text(sc(f"Error: {str(e)[:200]}"))
    context.user_data['awaiting'] = None

async def set_image_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_user.id not in config.ADMIN_IDS:
        return
    if not update.message.reply_to_message or not update.message.reply_to_message.photo:
        await update.message.reply_text(sc("Reply to an image with /setimage <cmd_name>"))
        return
    if len(context.args) < 1:
        await update.message.reply_text(sc("Usage: /setimage <cmd_name>"))
        return
    cmd_name = context.args[0]
    file_id = update.message.reply_to_message.photo[-1].file_id
    await database.set_image(cmd_name, file_id)
    await update.message.reply_text(sc(f"Image set for {cmd_name}."))

async def web_server():
    web_app = web.Application()
    web_app.router.add_get('/', lambda r: web.Response(text="Recon Syx Online."))
    runner = web.AppRunner(web_app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.WEBHOOK_PORT)
    await site.start()

def main():
    application = Application.builder().token(config.BOT_TOKEN).build()
    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("setimage", set_image_cmd))
    application.add_handler(CallbackQueryHandler(button_handler))
    application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_input))
    loop = asyncio.get_event_loop()
    loop.create_task(web_server())
    loop.create_task(application.initialize())
    loop.create_task(application.start())
    loop.run_forever()

if __name__ == '__main__':
    main()
