from .deps import re, socket, suppress
from .constants import CVE_HINTS, RECV_SIZE

# ══════════════════════════════════════════════════════════════════════════
#  PROBE ENGINE
# ══════════════════════════════════════════════════════════════════════════

HTTP_PROBE_TEMPLATE = (
    b"GET / HTTP/1.1\r\n"
    b"Host: {host}\r\n"
    b"User-Agent: Mozilla/5.0 OBannerGrab/1.0\r\n"
    b"Accept: */*\r\n"
    b"Connection: close\r\n\r\n"
)

PROBES: dict[int, bytes] = {
    22:   b"SSH-2.0-OBannerGrab_1.0\r\n",
    25:   b"EHLO obannergrab.local\r\n",
    110:  b"NOOP\r\n",
    143:  b"A001 NOOP\r\n",
    389:  b"",   # LDAP often greets / needs BIND — read only
    587:  b"EHLO obannergrab.local\r\n",
    5900: b"",   # VNC RFB greeting
    6379: b"*1\r\n$4\r\nPING\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
    11211:b"version\r\n",  # Memcached
    27017:b"",
    3306: b"",
}



def probe_service(sock: socket.socket, port: int, hostname: str) -> bytes:
    """Send port-appropriate probe and read response."""
    if port in (80, 8000, 8008, 8080, 8888, 8443, 443, 9000):
        probe = HTTP_PROBE_TEMPLATE.replace(b"{host}", hostname.encode())
        sock.sendall(probe)
    elif port in PROBES and PROBES[port]:
        sock.sendall(PROBES[port])
    # For FTP(21), MySQL(3306), MongoDB(27017) just read the greeting
    with suppress(Exception):
        return sock.recv(RECV_SIZE)
    return b""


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
        (r"\"version\"\s*:\s*\"([\d.]+)\"", lambda m: f"Elastic {m.group(1)}"),
        (r"MongoDB",                   lambda _: "MongoDB"),
        (r"OpenVPN",                   lambda _: "OpenVPN"),
        (r"220.*ESMTP",                lambda _: "SMTP/ESMTP"),
        (r"RFB ([\d.]+)",              lambda m: f"VNC RFB {m.group(1)}"),
        (r"([\d]+\.[\d]+\.[\d]+)",     lambda m: m.group(1)),
    ]
    for pattern, fmt in patterns:
        m = re.search(pattern, banner, re.IGNORECASE)
        if m:
            with suppress(Exception):
                return fmt(m)[:80]
    return ""


def check_cve_hints(banner: str) -> list[str]:
    """Return list of CVE/risk hints for a given banner."""
    hints = []
    for pat, hint in CVE_HINTS:
        if re.search(pat, banner, re.IGNORECASE):
            hints.append(hint)
    return hints


def get_ssl_info(sock) -> dict:
    """Extract TLS certificate metadata."""
    info = {"tls_version": "", "cipher": "", "cn": "", "expires": ""}
    try:
        info["tls_version"] = sock.version() or ""
        cipher = sock.cipher()
        info["cipher"] = cipher[0] if cipher else ""
        cert = sock.getpeercert()
        if cert:
            for field in cert.get("subject", []):
                for k, v in field:
                    if k == "commonName":
                        info["cn"] = v
            info["expires"] = cert.get("notAfter", "")
    except Exception:
        pass
    return info
