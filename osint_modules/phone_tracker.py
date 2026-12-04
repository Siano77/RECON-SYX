# language: Python, file: phone_tracker.py, target: Python 3.10+
# *dependencies: phonenumbers, aiohttp, asyncio, json*
import asyncio
import aiohttp
import phonenumbers
from phonenumbers import carrier, geocoder, timezone
import json
import sys

class PhoneTracker:
    def __init__(self, phone_number, hlr_api_key=None):
        self.raw_number = phone_number
        self.hlr_api_key = hlr_api_key
        self.results = {
            "raw_input": self.raw_number,
            "validation": {},
            "carrier_info": {},
            "geolocation": {},
            "line_type": "unknown",
            "live_hlr_status": {}
        }

    def parse_local_metadata(self):
        """extracts static osint metadata using libphonenumber"""
        try:
            parsed = phonenumbers.parse(self.raw_number, None)
            
            if not phonenumbers.is_valid_number(parsed):
                self.results["validation"] = {"is_valid": False, "possible": phonenumbers.is_possible_number(parsed)}
                return

            self.results["validation"] = {
                "is_valid": True,
                "is_possible": True,
                "e164_format": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
                "international_format": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
            }

            # carrier and line type
            self.results["carrier_info"] = {
                "name": carrier.name_for_number(parsed, 'en') or "Unknown",
                "type": phonenumbers.number_type(parsed).name,
                "original_carrier": carrier.original_carrier(parsed)
            }

            # geolocation and timezone
            self.results["geolocation"] = {
                "country": geocoder.description_for_number(parsed, 'en'),
                "region": geocoder.description_for_valid_number(parsed, 'en'),
                "timezones": list(timezone.time_zones_for_number(parsed))
            }

            print(f"[+] Parsed: {self.results['validation']['e164_format']} | Carrier: {self.results['carrier_info']['name']} | Region: {self.results['geolocation']['country']}")

        except phonenumbers.NumberParseException as e:
            print(f"[-] Parse error: {e}")
            self.results["validation"] = {"is_valid": False, "error": str(e)}

    async def query_live_hlr(self, session):
        """queries a live hlr api for routing and portability status"""
        if not self.hlr_api_key:
            print("[*] No HLR API key provided. Skipping live routing check.")
            return

        e164 = self.results["validation"].get("e164_format", self.raw_number)
        # abstractapi / apilayer standard hlr endpoint pattern
        api_url = f"https://api.apilayer.com/number_verification/validate?number={e164}"
        headers = {"apikey": self.hlr_api_key}

        try:
            async with session.get(api_url, headers=headers, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    self.results["live_hlr_status"] = {
                        "valid": data.get("valid"),
                        "reachable": data.get("reachable"),
                        "ported": data.get("ported"),
                        "roaming": data.get("roaming"),
                        "current_carrier": data.get("current_carrier", {}).get("name"),
                        "original_carrier": data.get("original_carrier", {}).get("name"),
                        "country_code": data.get("country_code"),
                        "international_format": data.get("international_format")
                    }
                    print(f"[+] Live HLR: Reachable={data.get('reachable')} | Ported={data.get('ported')} | Roaming={data.get('roaming')}")
                else:
                    print(f"[-] HLR API returned status {resp.status}")
        except Exception as e:
            print(f"[-] Live HLR query failed: {e}")

    async def run(self):
        print(f"[*] Starting phone recon on {self.raw_number}...")
        
        # phase 1: static parsing
        self.parse_local_metadata()
        
        if not self.results["validation"].get("is_valid"):
            print("[-] Number is invalid. Halting live HLR check.")
            return

        # phase 2: live hlr lookup
        timeout = aiohttp.ClientTimeout(total=20)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            await self.query_live_hlr(session)

        # output
        print("\n[*] Phone Recon Complete. Dumping JSON report...")
        output_file = f"{self.results['validation'].get('e164_format', 'phone')}_recon.json"
        with open(output_file, "w") as f:
            json.dump(self.results, f, indent=4)
        print(f"[+] Report saved to {output_file}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python phone_tracker.py <phone_number> [optional_hlr_api_key]")
        sys.exit(1)
    
    target_num = sys.argv[1]
    api_key = sys.argv[2] if len(sys.argv) > 2 else None
    
    tracker = PhoneTracker(target_num, api_key)
    asyncio.run(tracker.run())
