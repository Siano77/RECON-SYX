"""Coarse IP/phone-region map and local IMEI structure decoder; never live device tracking."""
import asyncio
import hashlib
import ipaddress
import json
import math
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote

import aiohttp
import phonenumbers
import requests
from PIL import ImageDraw
from phonenumbers import carrier, geocoder, region_code_for_number
from staticmap import CircleMarker, StaticMap

MAX_RESPONSE_BYTES = 256 * 1024
OSM_TILE_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
OSM_USER_AGENT = "ReconSyxTelegramBot/1.0"
TILE_CACHE_FALLBACK_SECONDS = 7 * 24 * 60 * 60
TILE_CACHE_DIR = Path(os.environ.get("RECON_SYX_OSM_CACHE", Path(tempfile.gettempdir()) / "recon-syx-osm-cache"))
TILE_CACHE_LOCK = threading.RLock()

# Illustrative country centers retained from the supplied implementation.
# They are not subscriber or handset coordinates.
COUNTRY_CENTERS = {
    "US": (37.0902, -95.7129),
    "GB": (55.3781, -3.4360),
    "NG": (9.0820, 8.6753),
    "IN": (20.5937, 78.9629),
    "DE": (51.1657, 10.4515),
}

# Kept from the supplied snippet as a limited, non-authoritative prefix table.
RBI_MAP = {
    "01": "British Approvals Board of Telecommunications (BABT)",
    "35": "British Approvals Board of Telecommunications (BABT)",
    "49": "FCC (USA)",
    "53": "FCC (USA)",
    "86": "TAF (Taiwan)",
    "99": "FCC (USA)",
}


def _cache_paths(url):
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
    return TILE_CACHE_DIR / f"{digest}.png", TILE_CACHE_DIR / f"{digest}.json"


def _read_cached_tile(url):
    image_path, meta_path = _cache_paths(url)
    try:
        content = image_path.read_bytes()
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        return content, meta
    except (OSError, ValueError, TypeError):
        return None, None


def _cache_ttl(headers, now):
    cache_control = headers.get("Cache-Control", "")
    directives = {part.strip().lower() for part in cache_control.split(",")}
    if "no-store" in directives or "no-cache" in directives:
        return 0
    for part in directives:
        match = re.fullmatch(r"max-age\s*=\s*\"?(\d+)\"?", part)
        if match:
            return max(0, int(match.group(1)))
    expires = headers.get("Expires")
    if expires:
        try:
            return max(0, int(parsedate_to_datetime(expires).timestamp() - now))
        except (TypeError, ValueError, OverflowError):
            pass
    return TILE_CACHE_FALLBACK_SECONDS


def _save_cached_tile(url, content, response_headers, previous_meta=None):
    now = time.time()
    ttl = _cache_ttl(response_headers, now)
    if ttl <= 0:
        return
    image_path, meta_path = _cache_paths(url)
    meta = {
        "stored_at": now,
        "expires_at": now + ttl,
        "etag": response_headers.get("ETag") or (previous_meta or {}).get("etag"),
        "last_modified": response_headers.get("Last-Modified") or (previous_meta or {}).get("last_modified"),
    }
    try:
        TILE_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with TILE_CACHE_LOCK:
            for path, payload in ((image_path, content), (meta_path, json.dumps(meta).encode("utf-8"))):
                with tempfile.NamedTemporaryFile(dir=TILE_CACHE_DIR, delete=False) as handle:
                    temp_path = Path(handle.name)
                    handle.write(payload)
                os.replace(temp_path, path)
    except OSError:
        # Rendering should still work when a local cache is unavailable.
        return


class _CachedStaticMap(StaticMap):
    """StaticMap subclass with a stable app User-Agent and local HTTP tile cache."""

    def get(self, url, **kwargs):
        if not url.startswith(OSM_TILE_URL.split("/{z}")[0] + "/"):
            return super().get(url, **kwargs)

        cached_content, cached_meta = _read_cached_tile(url)
        now = time.time()
        if cached_content and cached_meta and cached_meta.get("expires_at", 0) > now:
            return 200, cached_content

        headers = dict(kwargs.get("headers") or {})
        headers["User-Agent"] = OSM_USER_AGENT
        if cached_content and cached_meta:
            if cached_meta.get("etag"):
                headers["If-None-Match"] = cached_meta["etag"]
            if cached_meta.get("last_modified"):
                headers["If-Modified-Since"] = cached_meta["last_modified"]

        try:
            response = requests.get(
                url,
                headers=headers,
                timeout=kwargs.get("timeout") or 10,
            )
        except requests.RequestException:
            if cached_content:
                return 200, cached_content
            raise

        if response.status_code == 304 and cached_content:
            _save_cached_tile(url, cached_content, response.headers, cached_meta)
            return 200, cached_content
        if response.status_code == 200:
            _save_cached_tile(url, response.content, response.headers)
            return response.status_code, response.content
        if cached_content and response.status_code >= 500:
            return 200, cached_content
        return response.status_code, response.content


def _valid_coordinates(lat, lon):
    try:
        lat = float(lat)
        lon = float(lon)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(lat) or not math.isfinite(lon) or not -90 <= lat <= 90 or not -180 <= lon <= 180:
        return None
    return lat, lon


def _render_map(lat, lon, output_path, zoom):
    map_image = _CachedStaticMap(
        640,
        420,
        padding_x=24,
        padding_y=24,
        url_template=OSM_TILE_URL,
        tile_request_timeout=10,
        headers={"User-Agent": OSM_USER_AGENT},
        delay_between_retries=1,
    )
    map_image.add_marker(CircleMarker((lon, lat), "red", 18))
    image = map_image.render(zoom=zoom, center=(lon, lat))
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 397, 640, 420), fill="white")
    draw.text((8, 402), "© OpenStreetMap contributors", fill="#222222")
    image.save(output_path, format="PNG")


class LocationVisualizer:
    """Create a coarse map/report for a public IP or phone region; decode IMEI fields locally."""

    def __init__(self, query: str):
        self.query = str(query or "").strip()
        self.results = {
            "type": "unknown",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "data": {},
            "map_path": None,
            "scope_note": (
                "Approximate public-IP network geolocation or broad phone-number region metadata only. "
                "Neither identifies a subscriber nor locates a handset. IMEI input is decoded locally; "
                "no carrier or device-location lookup is performed."
            ),
        }

    @staticmethod
    def _luhn_valid(imei):
        total = 0
        for index, char in enumerate(imei):
            digit = int(char)
            if index % 2 == 1:
                digit *= 2
                if digit > 9:
                    digit -= 9
            total += digit
        return total % 10 == 0

    def decode_imei(self, imei: str) -> dict:
        """Decode IMEI structure only; no TAC database or tracking service is queried."""
        imei = re.sub(r"\D", "", imei)
        if len(imei) not in (14, 15):
            return {"error": "Invalid IMEI length. Enter 14 or 15 digits."}
        return {
            "imei": imei,
            "tac": imei[:8],
            "serial": imei[8:14],
            "checksum_digit": imei[14] if len(imei) == 15 else None,
            "checksum_valid": self._luhn_valid(imei) if len(imei) == 15 else None,
            "rbi_prefix": imei[:2],
            "rbi_label": RBI_MAP.get(imei[:2], "Unknown / not in the small local prefix table"),
            "note": "TAC is a device-type identifier; this bot does not query a device database or locate the handset. Prefix labels are a limited, non-authoritative local map.",
            "data_disclosure": "IMEI structure and checksum are processed locally; no device or location service is contacted.",
        }

    async def resolve_and_map(self, lat: float, lon: float, zoom: int = 10):
        """Render one static OSM map with a visible attribution footer."""
        coords = _valid_coordinates(lat, lon)
        if coords is None:
            self.results["map_status"] = "unavailable: invalid coordinates"
            return False
        handle = tempfile.NamedTemporaryFile(
            mode="wb", suffix="_location_map.png", prefix="recon_syx_", delete=False
        )
        output_path = handle.name
        handle.close()
        try:
            await asyncio.to_thread(_render_map, coords[0], coords[1], output_path, zoom)
            self.results["map_path"] = output_path
            self.results["map_status"] = "rendered"
            self.results["map_attribution"] = "© OpenStreetMap contributors"
            return True
        except Exception as exc:
            try:
                os.remove(output_path)
            except OSError:
                pass
            self.results["map_status"] = f"unavailable: {type(exc).__name__}"
            return False

    async def process_ip(self):
        """Get coarse coordinates for a globally routable public IP over HTTPS."""
        try:
            address = ipaddress.ip_address(self.query)
        except ValueError as exc:
            raise ValueError("Enter a public IP address, a phone number beginning with +, or a 14/15-digit IMEI.") from exc
        if not address.is_global:
            raise ValueError("Only globally routable public IP addresses are accepted.")

        self.results["type"] = "ip_network_map"
        self.results["provider"] = "FreeIPAPI over HTTPS"
        self.results["data"] = {"ip": str(address)}
        self.results["data"]["data_disclosure"] = "The public IP is sent to FreeIPAPI over HTTPS. OpenStreetMap receives only map-tile requests around the returned approximate coordinates, not the submitted IP address."
        timeout = aiohttp.ClientTimeout(total=8, connect=4)
        try:
            async with aiohttp.ClientSession(
                timeout=timeout,
                headers={"User-Agent": OSM_USER_AGENT},
            ) as session:
                url = f"https://free.freeipapi.com/api/v1/json/{quote(str(address), safe=':.')}"
                async with session.get(url, allow_redirects=False) as response:
                    if response.status != 200:
                        raise OSError(f"FreeIPAPI returned HTTP {response.status}")
                    body = await response.content.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise ValueError("IP information response exceeded the configured size limit.")
            data = json.loads(body.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Unexpected IP information response format.")
            coords = _valid_coordinates(data.get("latitude"), data.get("longitude"))
            self.results["data"].update({
                "city": str(data.get("cityName") or "")[:120] or None,
                "region": str(data.get("regionName") or "")[:120] or None,
                "country": str(data.get("countryName") or "")[:120] or None,
                "isp_or_asn_organization": str(data.get("asnOrganization") or "")[:160] or None,
                "latitude": coords[0] if coords else None,
                "longitude": coords[1] if coords else None,
                "precision_note": "IP geolocation is approximate network metadata and may indicate an ISP/VPN gateway or regional centroid, not a device or person's location.",
            })
            if coords:
                await self.resolve_and_map(*coords, zoom=10)
            else:
                self.results["map_status"] = "unavailable: provider returned no valid coordinates"
        except Exception as exc:
            self.results["status"] = "unavailable"
            self.results["reason"] = type(exc).__name__
            self.results["map_status"] = "unavailable: IP lookup failed"

    async def process_phone(self):
        """Return local numbering-plan metadata and optionally map a broad country center."""
        self.results["type"] = "phone_region"
        self.results["provider"] = "Local phonenumbers metadata"
        try:
            parsed = phonenumbers.parse(self.query, None)
        except phonenumbers.NumberParseException as exc:
            raise ValueError("Enter the phone number in international format, including its +country code.") from exc
        if not phonenumbers.is_valid_number(parsed):
            raise ValueError("That phone number is not valid according to the local numbering metadata. Include +country code.")

        region_code = region_code_for_number(parsed) or "ZZ"
        region = geocoder.description_for_number(parsed, "en") or "Unknown"
        self.results["data"] = {
            "number": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "region_description": region,
            "country_code": region_code,
            "carrier_label": carrier.name_for_number(parsed, "en") or "Unknown",
            "precision_note": "Static numbering-plan metadata only; it does not reveal the subscriber's location or live handset position.",
            "data_disclosure": "Phone-number parsing and metadata are local. If a country-center map is available, OpenStreetMap receives map-tile requests for that generic country center; the phone number is not sent.",
        }
        center = COUNTRY_CENTERS.get(region_code)
        if center:
            self.results["data"]["map_note"] = "Marker shows an illustrative country center only, not the phone's location."
            await self.resolve_and_map(*center, zoom=5)
        else:
            self.results["map_status"] = "not available for this country in the local center table"
            self.results["data"]["map_note"] = "No country-center marker is configured for this region; phone metadata is still included."

    def _write_report(self):
        report = {key: value for key, value in self.results.items() if key != "map_path"}
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="_location_report.json", prefix="recon_syx_", delete=False
        ) as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            return handle.name

    async def run(self) -> tuple[str, str | None]:
        if not self.query or len(self.query) > 64:
            raise ValueError("Enter one IP, international-format phone number, or 14/15-digit IMEI.")

        # Preserve the supplied snippet's interpretation of bare 14/15-digit strings as IMEIs.
        if re.fullmatch(r"\d{14,15}", self.query):
            self.results["type"] = "imei_decode"
            self.results["data"] = self.decode_imei(self.query)
            self.results["provider"] = "Local decoder; no external lookup"
            self.results["map_status"] = "not applicable to IMEI decoding"
            return self._write_report(), None

        try:
            ipaddress.ip_address(self.query)
        except ValueError:
            if self.query.startswith("+"):
                await self.process_phone()
            elif re.fullmatch(r"[\d().\s-]+", self.query):
                raise ValueError("For phone numbers, include the +country code. Bare 14/15-digit inputs are treated as IMEIs.")
            else:
                raise ValueError("Enter a public IP address, a phone number beginning with +, or a 14/15-digit IMEI.")
        else:
            await self.process_ip()

        return self._write_report(), self.results.get("map_path")
