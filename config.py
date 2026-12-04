import os

BOT_TOKEN = os.environ.get("BOT_TOKEN")
ADMIN_IDS = [int(x) for x in os.environ.get("ADMIN_IDS", "").split(",") if x]
FORCED_CHANNEL_ID = os.environ.get("FORCED_CHANNEL_ID") # e.g., "@yourchannel" or -100123...
WEBHOOK_URL = os.environ.get("WEBHOOK_URL") # e.g., https://your-app.onrender.com/
WEBHOOK_PORT = int(os.environ.get("PORT", 8080))
