"""SQLite persistence for bot media, user tracking, bans, admins, and settings."""
import os
import time

import aiosqlite

DB_PATH = os.environ.get("DATABASE_PATH", "recon_syx.db")


async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""CREATE TABLE IF NOT EXISTS images (
            command TEXT PRIMARY KEY, file_id TEXT)""")
        await db.execute("""CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY,
            is_subscribed INTEGER DEFAULT 0,
            username TEXT,
            first_name TEXT,
            created_at INTEGER,
            last_seen INTEGER,
            is_banned INTEGER DEFAULT 0,
            ban_reason TEXT
        )""")
        # Upgrade databases created by earlier bot versions without deleting data.
        cursor = await db.execute("PRAGMA table_info(users)")
        existing = {row[1] for row in await cursor.fetchall()}
        migrations = {
            "username": "TEXT",
            "first_name": "TEXT",
            "created_at": "INTEGER",
            "last_seen": "INTEGER",
            "is_banned": "INTEGER DEFAULT 0",
            "ban_reason": "TEXT",
        }
        for column, definition in migrations.items():
            if column not in existing:
                await db.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
        now = int(time.time())
        await db.execute(
            "UPDATE users SET created_at=COALESCE(created_at, ?), last_seen=COALESCE(last_seen, ?) ",
            (now, now),
        )
        await db.execute("""CREATE TABLE IF NOT EXISTS admins (
            user_id INTEGER PRIMARY KEY,
            added_by INTEGER,
            created_at INTEGER NOT NULL
        )""")
        await db.execute("""CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        )""")
        await db.execute("""CREATE TABLE IF NOT EXISTS scan_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            tool TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )""")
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


async def track_user(user_id: int, username: str | None, first_name: str | None):
    now = int(time.time())
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """INSERT INTO users (user_id, username, first_name, created_at, last_seen)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET
                 username=excluded.username,
                 first_name=excluded.first_name,
                 last_seen=excluded.last_seen""",
            (user_id, username, first_name, now, now),
        )
        await db.commit()


async def is_user_banned(user_id: int) -> bool:
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("SELECT is_banned FROM users WHERE user_id=?", (user_id,))
        row = await cursor.fetchone()
        return bool(row and row[0])


async def set_user_ban(user_id: int, banned: bool, reason: str | None = None):
    now = int(time.time())
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """INSERT INTO users (user_id, created_at, last_seen, is_banned, ban_reason)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET is_banned=excluded.is_banned,
                   ban_reason=excluded.ban_reason""",
            (user_id, now, now, int(banned), reason if banned else None),
        )
        await db.commit()


async def get_user(user_id: int):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT user_id, username, first_name, created_at, last_seen, is_banned, ban_reason FROM users WHERE user_id=?",
            (user_id,),
        )
        row = await cursor.fetchone()
        return dict(row) if row else None


async def get_recent_users(limit: int = 15):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT user_id, username, first_name, last_seen, is_banned FROM users ORDER BY last_seen DESC LIMIT ?",
            (max(1, min(limit, 50)),),
        )
        return [dict(row) for row in await cursor.fetchall()]


async def get_user_stats():
    now = int(time.time())
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            "SELECT COUNT(*), COALESCE(SUM(is_banned), 0), COALESCE(SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END), 0) FROM users",
            (now - 86400,),
        )
        total, banned, active_24h = await cursor.fetchone()
        return {
            "total_users": total or 0,
            "banned_users": banned or 0,
            "active_users": (total or 0) - (banned or 0),
            "active_24h": active_24h or 0,
        }


async def record_scan(user_id: int, tool: str):
    """Record usage category only; never store the submitted target."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO scan_events (user_id, tool, created_at) VALUES (?, ?, ?)",
            (user_id, tool, int(time.time())),
        )
        await db.commit()


async def get_scan_stats():
    now = int(time.time())
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END), 0) FROM scan_events",
            (now - 86400,),
        )
        total, recent = await cursor.fetchone()
        return {"total_scans": total or 0, "scans_24h": recent or 0}


async def get_broadcast_user_ids():
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("SELECT user_id FROM users WHERE is_banned=0 ORDER BY user_id")
        return [row[0] for row in await cursor.fetchall()]


async def get_dynamic_admin_ids() -> set[int]:
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("SELECT user_id FROM admins")
        return {row[0] for row in await cursor.fetchall()}


async def list_admin_ids() -> list[int]:
    return sorted(await get_dynamic_admin_ids())


async def add_admin(user_id: int, added_by: int):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT OR IGNORE INTO admins (user_id, added_by, created_at) VALUES (?, ?, ?)",
            (user_id, added_by, int(time.time())),
        )
        await db.commit()


async def remove_admin(user_id: int):
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("DELETE FROM admins WHERE user_id=?", (user_id,))
        await db.commit()
        return cursor.rowcount > 0


async def get_setting(key: str) -> str | None:
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("SELECT value FROM settings WHERE key=?", (key,))
        row = await cursor.fetchone()
        return row[0] if row else None


async def set_setting(key: str, value: str):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, value, int(time.time())),
        )
        await db.commit()


async def delete_setting(key: str):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("DELETE FROM settings WHERE key=?", (key,))
        await db.commit()
