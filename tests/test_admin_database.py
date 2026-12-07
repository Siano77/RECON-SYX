import sqlite3
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import bot
import config
import database
from telegram import BotCommandScopeChat
from telegram.error import TelegramError
from telegram.ext import ApplicationHandlerStop


class AdminDatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.sqlite3"
        self.db_patch = patch.object(database, "DB_PATH", str(self.db_path))
        self.db_patch.start()
        await database.init_db()

    async def asyncTearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    async def test_tracks_users_and_reports_counts_without_target_data(self):
        await database.track_user(123, "alice", "Alice")
        await database.record_scan(123, "domain")
        self.assertFalse(await database.is_user_banned(123))
        self.assertEqual((await database.get_user_stats())["total_users"], 1)
        self.assertEqual((await database.get_scan_stats())["total_scans"], 1)
        with sqlite3.connect(self.db_path) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(scan_events)")}
            self.assertEqual(columns, {"id", "user_id", "tool", "created_at"})

    async def test_bans_persist_and_unban(self):
        await database.set_user_ban(456, True, "test reason")
        self.assertTrue(await database.is_user_banned(456))
        user = await database.get_user(456)
        self.assertEqual(user["ban_reason"], "test reason")
        await database.set_user_ban(456, False)
        self.assertFalse(await database.is_user_banned(456))

    async def test_dynamic_admin_and_force_join_settings_persist(self):
        await database.add_admin(789, 123)
        self.assertEqual(await database.get_dynamic_admin_ids(), {789})
        self.assertTrue(await database.remove_admin(789))
        self.assertEqual(await database.get_dynamic_admin_ids(), set())
        await database.set_setting("force_join_channel", "@example")
        self.assertEqual(await database.get_setting("force_join_channel"), "@example")

    def test_force_join_list_parser_accepts_public_and_private_chats(self):
        chats = bot.parse_force_join_chats(
            "@publicgroup\n-1001234567890|https://t.me/+InviteCode"
        )
        self.assertEqual(chats, [
            {"chat_id": "@publicgroup", "invite_url": ""},
            {"chat_id": "-1001234567890", "invite_url": "https://t.me/+InviteCode"},
        ])
        with self.assertRaises(ValueError):
            bot.parse_force_join_chats("@publicgroup\n@publicgroup")
        with self.assertRaises(ValueError):
            bot.parse_force_join_chats("-1001234567890|https://example.com/invite")

    async def test_force_join_requires_membership_in_every_chat(self):
        chats = [
            {"chat_id": "@publicgroup", "invite_url": ""},
            {"chat_id": "-1001234567890", "invite_url": "https://t.me/+InviteCode"},
        ]
        await database.set_setting("force_join_chats", json.dumps(chats))
        get_member = AsyncMock(side_effect=[
            SimpleNamespace(status="member"),
            SimpleNamespace(status="left"),
        ])
        context = SimpleNamespace(bot=SimpleNamespace(get_chat_member=get_member))
        self.assertFalse(await bot.is_subscribed(123, context))
        self.assertEqual(get_member.await_count, 2)
        self.assertEqual(get_member.await_args_list[1].args[0], -1001234567890)

        get_member.side_effect = [
            SimpleNamespace(status="member"),
            SimpleNamespace(status="administrator"),
        ]
        self.assertTrue(await bot.is_subscribed(123, context))

    async def test_legacy_force_join_setting_still_works_as_one_chat(self):
        await database.set_setting("force_join_channel", "@legacygroup")
        self.assertEqual(await bot.get_force_join_chats(), [
            {"chat_id": "@legacygroup", "invite_url": ""}
        ])

    async def test_railway_multi_chat_list_is_used_without_panel_override(self):
        with patch.object(config, "FORCED_CHANNEL_IDS", ["@publicgroup", "-1001234567890"]):
            self.assertEqual(await bot.get_force_join_chats(), [
                {"chat_id": "@publicgroup", "invite_url": ""},
                {"chat_id": "-1001234567890", "invite_url": ""},
            ])

    async def test_malformed_persisted_force_join_list_fails_closed(self):
        await database.set_setting("force_join_chats", "not-json")
        get_member = AsyncMock(side_effect=TelegramError("invalid chat id"))
        context = SimpleNamespace(bot=SimpleNamespace(get_chat_member=get_member))
        self.assertFalse(await bot.is_subscribed(123, context))

    async def test_old_database_migrates_without_losing_existing_user_or_image(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute("DROP TABLE users")
            db.execute("CREATE TABLE users (user_id INTEGER PRIMARY KEY, is_subscribed INTEGER DEFAULT 0)")
            db.execute("INSERT INTO users (user_id, is_subscribed) VALUES (321, 1)")
            db.execute("INSERT OR REPLACE INTO images (command, file_id) VALUES ('start', 'existing-image')")
        await database.init_db()
        user = await database.get_user(321)
        self.assertEqual(user["user_id"], 321)
        self.assertFalse(user["is_banned"])
        self.assertEqual(await database.get_image("start"), "existing-image")

    async def test_environment_admins_and_dynamic_admins_are_combined(self):
        await database.add_admin(222, 111)
        with patch.object(config, "ADMIN_IDS", [111]):
            self.assertTrue(await bot.is_admin_user(111))
            self.assertTrue(await bot.is_admin_user(222))
            self.assertFalse(await bot.is_admin_user(333))

    async def test_banned_user_is_stopped_before_normal_handlers(self):
        await database.set_user_ban(555, True)
        message = SimpleNamespace(reply_text=AsyncMock())
        update = SimpleNamespace(
            effective_user=SimpleNamespace(id=555, username="blocked", first_name="Blocked", is_bot=False),
            callback_query=None,
            effective_message=message,
        )
        with self.assertRaises(ApplicationHandlerStop):
            await bot.track_and_gate(update, SimpleNamespace())
        message.reply_text.assert_awaited_once()


class CommandMenuTests(unittest.IsolatedAsyncioTestCase):
    def test_global_commands_exclude_admin_and_experimental_commands(self):
        public_names = {command.command for command in bot.BOT_COMMANDS}
        self.assertTrue({"start", "menu", "peak"}.issubset(public_names))
        self.assertTrue(
            {"port", "admin", "adminusers", "broadcast", "forcejoin",
             "sherlock", "maigret", "holehe", "ghunt", "h8mail"}.isdisjoint(public_names)
        )

    def test_admin_commands_include_experimental_only_when_enabled(self):
        with patch.object(config, "EXPERIMENTAL_OSINT_TEST_MODE", False):
            disabled = {command.command for command in bot.admin_bot_commands()}
        self.assertIn("admin", disabled)
        self.assertIn("port", disabled)
        self.assertNotIn("sherlock", disabled)

        with patch.object(config, "EXPERIMENTAL_OSINT_TEST_MODE", True):
            enabled = {command.command for command in bot.admin_bot_commands()}
        self.assertTrue({"sherlock", "maigret", "holehe", "ghunt", "h8mail"}.issubset(enabled))

    async def test_private_menu_sets_admin_scope_for_requested_user(self):
        application = SimpleNamespace(bot=SimpleNamespace(set_my_commands=AsyncMock()))
        with patch.object(config, "EXPERIMENTAL_OSINT_TEST_MODE", True):
            await bot.set_private_command_menu(application, 987654, True)
        args, kwargs = application.bot.set_my_commands.await_args
        self.assertIsInstance(kwargs["scope"], BotCommandScopeChat)
        self.assertEqual(kwargs["scope"].chat_id, 987654)
        self.assertIn("sherlock", {command.command for command in args[0]})

    async def test_private_nonadmin_menu_contains_only_public_commands(self):
        application = SimpleNamespace(bot=SimpleNamespace(set_my_commands=AsyncMock()))
        await bot.set_private_command_menu(application, 987654, False)
        args, kwargs = application.bot.set_my_commands.await_args
        self.assertIsInstance(kwargs["scope"], BotCommandScopeChat)
        self.assertEqual(kwargs["scope"].chat_id, 987654)
        self.assertEqual(args[0], bot.BOT_COMMANDS)


if __name__ == "__main__":
    unittest.main()
