import aiosqlite
import os

DB_PATH = "recon_syx.db"

async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""CREATE TABLE IF NOT EXISTS images (
            command TEXT PRIMARY KEY, file_id TEXT)""")
        await db.execute("""CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY, is_subscribed INTEGER DEFAULT 0)""")
        await db.commit()

async def get_image(command: str) -> str:
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("SELECT file_id FROM images WHERE command=?", (command,))
        row = await cursor.fetchone()
        return row[0] if row else None

async def set_image(command: str, file_id: str):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT OR REPLACE INTO images (command, file_id) VALUES (?, ?)", (command, file_id))
        await db.commit()
