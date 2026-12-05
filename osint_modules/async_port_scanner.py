# language: Python, file: async_port_scanner.py, target: Python 3.10+
# *dependencies: asyncio, socket, json*
import asyncio
import ipaddress
import socket
import json
import sys
import time
import tempfile
from typing import List, Dict, Any

TOP_100_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465,
    514, 515, 587, 636, 993, 995, 1433, 1434, 1521, 1723, 2049, 2082, 2083, 2086,
    2087, 2096, 2181, 3000, 3128, 3306, 3333, 3389, 4443, 5000, 5432, 5900, 5985,
    5986, 6379, 6443, 8000, 8008, 8009, 8080, 8081, 8083, 8088, 8443, 8888, 9000,
    9090, 9200, 9300, 9418, 9999, 10000, 10250, 11211, 15672, 27017, 27018, 27019,
    28017, 50000, 50070, 61616
]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Proxy", 27017: "MongoDB"
}

class AsyncPortScanner:
    def __init__(self, target: str, ports: List[int] = None, timeout: float = 1.5, concurrency: int = 40):
        self.target = target
        self.ports = ports or TOP_100_PORTS
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(concurrency)
        self.results: List[Dict[str, Any]] = []
        self.resolved_ip = None

    async def resolve_target(self) -> bool:
        loop = asyncio.get_running_loop()
        try:
            raw_target = self.target.strip().rstrip(".")
            try:
                literal = ipaddress.ip_address(raw_target)
                addresses = [str(literal)]
            except ValueError:
                from .domain_audit import normalize_domain
                hostname = normalize_domain(raw_target)
                infos = await loop.getaddrinfo(hostname, None, family=socket.AF_UNSPEC)
                addresses = sorted({info[4][0] for info in infos})
            if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
                return False
            self.resolved_ip = addresses[0]
            return True
        except (socket.gaierror, ValueError, OSError):
            return False

    async def grab_banner(self, reader: asyncio.StreamReader) -> str:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=1.5)
            return data.decode('utf-8', errors='ignore').strip().replace('\r', '').replace('\n', ' ')[:150]
        except Exception:
            return ""

    async def scan_port(self, port: int) -> None:
        async with self.semaphore:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.resolved_ip, port), timeout=self.timeout
                )
                service = SERVICE_MAP.get(port, "unknown")
                banner = await self.grab_banner(reader)
                if service == "unknown" and banner:
                    b_lower = banner.lower()
                    if "ssh" in b_lower: service = "SSH"
                    elif "ftp" in b_lower: service = "FTP"
                    elif "smtp" in b_lower or "220" in banner: service = "SMTP"
                    elif "http" in b_lower: service = "HTTP"
                self.results.append({"port": port, "state": "open", "service": service, "banner": banner or None})
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def run(self) -> str:
        if not await self.resolve_target():
            return ""
        tasks = [self.scan_port(port) for port in self.ports]
        await asyncio.gather(*tasks)
        self.results.sort(key=lambda x: x['port'])
        report = {"target": self.target, "resolved_ip": self.resolved_ip, "open_ports": self.results}
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix="_port_scan.json", prefix="recon_syx_", delete=False
        )
        outfile = handle.name
        with handle as f:
            json.dump(report, f, indent=4)
        return outfile
