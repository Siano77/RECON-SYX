import unittest
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import config
from osint_modules import experimental_osint as experimental


class ExperimentalOsintTests(unittest.TestCase):
    def test_username_requires_exact_self_test_allowlist(self):
        with patch.object(config, "OSINT_TEST_USERNAMES", {"myself"}):
            self.assertEqual(experimental._normalize_target("sherlock", "@MySelf"), "MySelf")
            with self.assertRaises(ValueError):
                experimental._normalize_target("sherlock", "someone_else")

    def test_email_requires_exact_self_test_allowlist(self):
        with patch.object(config, "OSINT_TEST_EMAILS", {"self@example.com"}):
            self.assertEqual(experimental._normalize_target("holehe", "Self@Example.com"), "Self@Example.com")
            with self.assertRaises(ValueError):
                experimental._normalize_target("holehe", "other@example.com")

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits are required")
    def test_secret_file_requires_owner_only_permissions(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            secret = Path(temp_dir) / "secret.txt"
            secret.write_text("not a real credential", encoding="utf-8")
            secret.chmod(0o644)
            with self.assertRaises(RuntimeError):
                experimental._require_private_file(str(secret), "TEST_SECRET_PATH", "secret file")
            secret.chmod(0o600)
            self.assertEqual(experimental._require_private_file(str(secret), "TEST_SECRET_PATH", "secret file"), secret)

    def test_sherlock_output_keeps_only_positive_https_profile_urls(self):
        raw = (
            "[-] Not found: https://absent.example/user\n"
            "[+] Profile: https://social.example/user?token=private\n"
            "[+] Unsafe: http://insecure.example/user\n"
        )
        self.assertEqual(
            experimental._parse_username_results("sherlock", raw),
            ["https://social.example/user"],
        )

    def test_maigret_output_ignores_unclaimed_rows(self):
        raw = (
            "[-] Site: https://no.example/user\n"
            "[+] Site: https://yes.example/user\n"
            "[?] Unknown: https://maybe.example/user\n"
        )
        self.assertEqual(
            experimental._parse_username_results("maigret", raw),
            ["https://yes.example/user"],
        )

    def test_holehe_output_only_returns_service_domains(self):
        raw = (
            "user@example.com\n"
            "[+] sample.example recovery email owner@private.example / FullName Hidden Person\n"
            "[-] unused.example\n"
        )
        self.assertEqual(experimental._parse_holehe_results(raw), ["sample.example"])

    def test_h8mail_summary_only_keeps_allowlisted_provider_counts(self):
        raw = 'SAFE_SUMMARY:{"HIBP":2,"PASSWORDS":9,"UNKNOWN_PROVIDER":1}\n'
        self.assertEqual(experimental._parse_h8mail_summary(raw), ["HIBP: 2 finding record(s)"])

    def test_ghunt_summary_omits_account_details(self):
        import json

        report = {
            "PROFILE_CONTAINER": {
                "profile": {"name": "Sensitive Name", "gaia_id": "123456"},
                "play_games": {"name": "Private Player"},
                "maps": {"stats": {"reviews": 5}},
                "calendar": {"events": ["Private event"]},
            }
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(temp_dir) / "report.json"
            report_path.write_text(json.dumps(report), encoding="utf-8")
            output = "\n".join(experimental._parse_ghunt_report(report_path))
        self.assertIn("Public Google profile container: found.", output)
        self.assertNotIn("Sensitive Name", output)
        self.assertNotIn("123456", output)
        self.assertNotIn("Private event", output)


if __name__ == "__main__":
    unittest.main()
