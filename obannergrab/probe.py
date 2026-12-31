from .deps import re, socket, suppress
from .constants import CVE_HINTS, RECV_SIZE

# ══════════════════════════════════════════════════════════════════════════
#  PROBE ENGINE
# ══════════════════════════════════════════════════════════════════════════

HTTP_PROBE_TEMPLATE = (
    b"GET / HTTP/1.1\r\n"
    b"Host: {host}\r\n"
    b"User-Agent: Mozilla/5.0 OBannerGrab/2.0.0\r\n"
    b"Accept: */*\r\n"
    b"Connection: close\r\n\r\n"
)

HTTP_PORTS = {80, 443, 631, 2082, 2083, 2375, 2376, 3000, 3128, 5000, 5985,
              6443, 7001, 8000, 8008, 8080, 8443, 8888, 9000, 50070}

PROBES: dict[int, bytes] = {
    22:   b"SSH-2.0-OBannerGrab_2.0.0\r\n",
    25:   b"EHLO obannergrab.local\r\n",
    110:  b"NOOP\r\n",
    143:  b"A001 NOOP\r\n",
    389:  b"",   # LDAP often greets / needs BIND — read only
    587:  b"EHLO obannergrab.local\r\n",
    5900: b"",   # VNC RFB greeting
    6379: b"*1\r\n$4\r\nPING\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
    11211:b"version\r\n",  # Memcached
    27017:b"GET / HTTP/1.0\r\n\r\n",  # MongoDB answers HTTP with a clear message
    3306: b"",
}



def _read_reply(sock: socket.socket, end: bytes = b"", to_close: bool = False) -> bytes:
    """Read one reply; optionally keep reading to a marker or to connection close."""
    data = b""
    with suppress(OSError):
        while len(data) < RECV_SIZE:
            chunk = sock.recv(RECV_SIZE - len(data))
            data += chunk
            if not chunk or not (end or to_close) or (end and end in data):
                break
    return data


def probe_service(sock: socket.socket, port: int, hostname: str) -> bytes:
    """Send port-appropriate probe and read response."""
    http = port in HTTP_PORTS
    probe = (HTTP_PROBE_TEMPLATE.replace(b"{host}", hostname.encode())
             if http else PROBES.get(port, b""))
    with suppress(OSError):
        if probe:
            sock.sendall(probe)
    # Ports without a probe (FTP, MySQL, ...) send their greeting first
    return _read_reply(sock, end=b"\r\n\r\n" if http else b"",
                       to_close=port in (9200, 27017))


def decode_banner(data: bytes) -> str:
    """Turn a raw reply into text, including the binary MySQL greeting."""
    if len(data) > 7 and data[3] == 0 and data[4] == 0x0A:
        version = data[5:].split(b"\0", 1)[0].decode("ascii", errors="replace")
        if "mariadb" in version.lower():
            return "MariaDB " + version.removeprefix("5.5.5-")
        return "MySQL " + version
    if len(data) > 7 and data[3] == 0 and data[4] == 0xFF:
        return "MySQL error: " + data[7:].decode(errors="ignore").strip()
    return data.decode(errors="ignore").strip()


def _match_text(banner: str) -> str:
    """Text used for matching. Web page content is ignored to avoid false hits."""
    if not banner.startswith("HTTP/"):
        return banner
    head, _, body = banner.partition("\r\n\r\n")
    if "You Know, for Search" in body or "access MongoDB over HTTP" in body:
        return banner
    return head


def fingerprint_banner(banner: str, port: int) -> str:
    """Extract product/version string from banner."""
    patterns = [
        (r"SSH-([\d.]+)-(\S+)",        lambda m: f"SSH {m.group(1)} / {m.group(2)}"),
        (r"OpenSSH_([\d.p]+)",         lambda m: f"OpenSSH {m.group(1)}"),
        (r"vsftpd\s*([\d.]+)",         lambda m: f"vsftpd {m.group(1)}"),
        (r"ProFTPD\s*([\d.]+)",        lambda m: f"ProFTPD {m.group(1)}"),
        (r"FileZilla Server ([\d.]+)", lambda m: f"FileZilla {m.group(1)}"),
        (r"Microsoft FTP",             lambda _: "Microsoft FTP"),
        (r"Server:\s*([^\r\n]{1,80})", lambda m: m.group(1).strip()),
        (r"Apache/([\d.]+)",           lambda m: f"Apache {m.group(1)}"),
        (r"nginx/([\d.]+)",            lambda m: f"nginx {m.group(1)}"),
        (r"Microsoft-IIS/([\d.]+)",    lambda m: f"IIS {m.group(1)}"),
        (r"lighttpd/([\d.]+)",         lambda m: f"lighttpd {m.group(1)}"),
        (r"Postfix\s*([\d.]+)?",       lambda m: f"Postfix {(m.group(1) or '')}".strip()),
        (r"Exim\s*([\d.]+)",           lambda m: f"Exim {m.group(1)}"),
        (r"Sendmail\s*([\d./]+)",      lambda m: f"Sendmail {m.group(1)}"),
        (r"MySQL\s+([\d.]+)",          lambda m: f"MySQL {m.group(1)}"),
        (r"MariaDB\s+([\d.]+)",        lambda m: f"MariaDB {m.group(1)}"),
        (r"\+PONG",                    lambda _: "Redis"),
        (r"\"number\"\s*:\s*\"([\d.]+)\"[\s\S]*You Know, for Search", lambda m: f"Elastic {m.group(1)}"),
        (r"MongoDB",                   lambda _: "MongoDB"),
        (r"OpenVPN",                   lambda _: "OpenVPN"),
        (r"220.*ESMTP",                lambda _: "SMTP/ESMTP"),
        (r"RFB ([\d.]+)",              lambda m: f"VNC RFB {m.group(1)}"),
    ]
    banner = _match_text(banner)
    if not banner.startswith("HTTP/"):
        # Bare version number, but never part of an IP address
        patterns.append((r"(?<![\d.])(\d+\.\d+\.\d+)(?!\.?\d)", lambda m: m.group(1)))
    for pattern, fmt in patterns:
        m = re.search(pattern, banner, re.IGNORECASE)
        if m:
            with suppress(Exception):
                return fmt(m)[:80]
    return ""


def check_cve_hints(banner: str) -> list[str]:
    """Return list of CVE/risk hints for a given banner."""
    hints = []
    banner = _match_text(banner)
    for pat, hint in CVE_HINTS:
        if re.search(pat, banner, re.IGNORECASE):
            hints.append(hint)
    return hints
