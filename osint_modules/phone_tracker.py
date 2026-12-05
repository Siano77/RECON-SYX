"""Static phone-number metadata. Does not identify an owner or provide live location."""
import json
import tempfile
from datetime import datetime, timezone

import phonenumbers
from phonenumbers import carrier, geocoder, timezone as phone_timezone


class PhoneTracker:
    def __init__(self, phone_number, hlr_api_key=None):
        # hlr_api_key remains accepted for backwards compatibility, but is never used.
        self.raw_number = str(phone_number).strip()
        self.results = {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "lookup_type": "static numbering-plan metadata",
            "privacy_note": "This report does not identify a subscriber or determine live location.",
            "validation": {},
            "number_metadata": {},
        }

    def parse_local_metadata(self):
        try:
            parsed = phonenumbers.parse(self.raw_number, None)
        except phonenumbers.NumberParseException as exc:
            self.results["validation"] = {
                "is_valid": False,
                "is_possible": False,
                "error": str(exc),
            }
            return

        possible = phonenumbers.is_possible_number(parsed)
        valid = phonenumbers.is_valid_number(parsed)
        self.results["validation"] = {
            "is_valid": valid,
            "is_possible": possible,
            "e164_format": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "international_format": phonenumbers.format_number(
                parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
            ),
        }
        if not valid:
            return

        self.results["number_metadata"] = {
            "country_calling_code": parsed.country_code,
            "region_description": geocoder.description_for_number(parsed, "en") or "Unknown",
            "original_carrier_label": carrier.name_for_number(parsed, "en") or "Unknown",
            "number_type": phonenumbers.PhoneNumberType.to_string(phonenumbers.number_type(parsed)),
            "time_zones": list(phone_timezone.time_zones_for_number(parsed)),
        }

    async def run(self):
        self.parse_local_metadata()
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="_phone_info.json", prefix="recon_syx_", delete=False
        ) as handle:
            json.dump(self.results, handle, indent=2)
            return handle.name
