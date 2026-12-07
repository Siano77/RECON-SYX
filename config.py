import os

BOT_TOKEN = os.environ.get("BOT_TOKEN")
ADMIN_IDS = [int(x) for x in os.environ.get("ADMIN_IDS", "").split(",") if x]
FORCED_CHANNEL_ID = os.environ.get("FORCED_CHANNEL_ID") # e.g., "@yourchannel" or -100123...
FORCED_CHANNEL_IDS = [
    value.strip()
    for value in os.environ.get("FORCED_CHANNEL_IDS", "").split(",")
    if value.strip()
]  # Optional comma-separated list; supersedes FORCED_CHANNEL_ID when configured
SUPPORT_URL = os.environ.get("SUPPORT_URL", "").strip() # e.g., https://t.me/your_username
WEBHOOK_URL = os.environ.get("WEBHOOK_URL") # e.g., https://your-app.onrender.com/
WEBHOOK_PORT = int(os.environ.get("PORT", 8080))

# Experimental third-party tools are disabled unless explicitly enabled on a private test deployment.
EXPERIMENTAL_OSINT_TEST_MODE = os.environ.get("ENABLE_EXPERIMENTAL_OSINT_TESTS", "0").strip() == "1"
OSINT_TEST_USERNAMES = {
    value.strip().lstrip("@").casefold()
    for value in os.environ.get("OSINT_TEST_USERNAMES", "").split(",")
    if value.strip()
}
OSINT_TEST_EMAILS = {
    value.strip().casefold()
    for value in os.environ.get("OSINT_TEST_EMAILS", "").split(",")
    if value.strip()
}
