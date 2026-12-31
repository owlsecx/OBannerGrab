from .deps import datetime, hashlib, ipaddress, os, re, ssl, suppress, timezone, warnings

# ══════════════════════════════════════════════════════════════════════════
#  TLS CERTIFICATES & CHECKS
# ══════════════════════════════════════════════════════════════════════════

# Old protocol versions are requested on purpose, to report servers using them
warnings.filterwarnings("ignore", category=DeprecationWarning, message="ssl")

CERT_WARN_DAYS = 30
CA_BUNDLE      = "/etc/ssl/certs/ca-certificates.crt"
OLD_PROTOCOLS  = ("SSLv3", "TLSv1", "TLSv1.1")

SIGNATURE_OIDS = {
    "2a864886f70d010104": "md5WithRSA",      "2a864886f70d010105": "sha1WithRSA",
    "2a864886f70d01010b": "sha256WithRSA",   "2a864886f70d01010c": "sha384WithRSA",
    "2a864886f70d01010d": "sha512WithRSA",   "2a864886f70d01010a": "RSA-PSS",
    "2a8648ce3d0401":     "sha1WithECDSA",   "2a8648ce3d040302":   "sha256WithECDSA",
    "2a8648ce3d040303":   "sha384WithECDSA", "2a8648ce3d040304":   "sha512WithECDSA",
    "2b6570":             "Ed25519",         "2b6571":             "Ed448",
}
CURVE_OIDS = {
    "2a8648ce3d030107": "P-256", "2b81040022": "P-384",
    "2b81040023":       "P-521", "2b8104000a": "secp256k1",
}


def _der_items(data: bytes) -> list:
    """Split DER bytes into (tag, content) pairs."""
    items, i = [], 0
    while i + 2 <= len(data):
        tag, length = data[i], data[i + 1]
        i += 2
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(data[i:i + n], "big")
            i += n
        items.append((tag, data[i:i + length]))
        i += length
    return items


def _der_name(name: bytes) -> str:
    """Common name of a certificate subject or issuer, else its organisation."""
    found = {}
    for _, rdn in _der_items(name):
        for _, attr in _der_items(rdn):
            oid, value = _der_items(attr)[:2]
            enc = "utf-16-be" if value[0] == 0x1E else "utf-8"
            found[oid[1]] = value[1].decode(enc, errors="replace")
    return found.get(b"\x55\x04\x03") or found.get(b"\x55\x04\x0a") or ""


def _der_time(item: tuple) -> datetime:
    tag, raw = item
    text = raw.decode("ascii")
    if tag == 0x17:                # UTCTime has a two-digit year
        text = ("20" if int(text[:2]) < 50 else "19") + text
    return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def _der_key(spki: bytes) -> str:
    """Public key type and size, e.g. 'RSA 2048' or 'EC P-256'."""
    algorithm, bits = _der_items(spki)[:2]
    parts = _der_items(algorithm[1])
    oid   = parts[0][1].hex()
    if oid == "2a864886f70d010101":
        modulus = _der_items(_der_items(bits[1][1:])[0][1])[0][1]
        return f"RSA {int.from_bytes(modulus, 'big').bit_length()}"
    if oid == "2a8648ce3d0201":
        return "EC " + CURVE_OIDS.get(parts[1][1].hex(), "curve")
    return SIGNATURE_OIDS.get(oid, "unknown")


def _der_san(extensions: list) -> list:
    """DNS names and IP addresses the certificate is valid for."""
    names = []
    for tag, content in extensions:
        if tag != 0xA3:
            continue
        for _, ext in _der_items(_der_items(content)[0][1]):
            fields = _der_items(ext)
            if fields[0][1] != b"\x55\x1d\x11":
                continue
            for kind, value in _der_items(_der_items(fields[-1][1])[0][1]):
                if kind == 0x82:
                    names.append(value.decode("ascii", errors="replace"))
                elif kind == 0x87:
                    names.append(str(ipaddress.ip_address(value)))
    return names


def parse_certificate(der: bytes) -> dict:
    """Read a DER certificate.

    getpeercert() returns an empty dict when verification is off, so the
    raw certificate is parsed instead.
    """
    tbs, signature = _der_items(_der_items(der)[0][1])[:2]
    parts = _der_items(tbs[1])
    if parts[0][0] == 0xA0:        # optional version field
        parts = parts[1:]
    issuer, validity, subject, spki = (p[1] for p in parts[2:6])
    start, end = (_der_time(t) for t in _der_items(validity)[:2])
    oid = _der_items(signature[1])[0][1].hex()
    return {
        "cn":          _der_name(subject),
        "expires":     end.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "issuer":      _der_name(issuer),
        "not_before":  start.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "days_left":   (end - datetime.now(timezone.utc)).days,
        "san":         _der_san(parts[6:]),
        "key":         _der_key(spki),
        "signature":   SIGNATURE_OIDS.get(oid, "unknown"),
        "self_signed": issuer == subject,
        "sha256":      hashlib.sha256(der).hexdigest(),
    }


def get_ssl_info(sock) -> dict:
    """Protocol, cipher and certificate details of an open TLS connection."""
    info = {"tls_version": "", "cipher": "", "cn": "", "expires": "", "tls": {}}
    try:
        info["tls_version"] = sock.version() or ""
        cipher = sock.cipher()
        info["cipher"] = cipher[0] if cipher else ""
        der = sock.getpeercert(binary_form=True)
        if der:
            cert = parse_certificate(der)
            info["cn"], info["expires"] = cert.pop("cn"), cert.pop("expires")
            info["tls"] = cert
    except Exception:
        pass
    return info


def tls_context(version=None, verify: bool = False) -> ssl.SSLContext:
    """Client context that accepts any server, or checks the chain on request."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    if verify:
        if os.path.exists(CA_BUNDLE):
            ctx.load_verify_locations(CA_BUNDLE)
        else:
            ctx.load_default_certs()
        return ctx
    ctx.verify_mode = ssl.CERT_NONE
    # Accept TLS 1.0/1.1 so outdated servers are reported
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    if version:
        ctx.minimum_version = ctx.maximum_version = version
    return ctx


def deep_tls_check(connect, hostname: str) -> dict:
    """Extra connections: is the chain trusted, which protocols are accepted."""
    found = {"trusted": "", "protocols": []}
    try:
        with tls_context(verify=True).wrap_socket(connect(), server_hostname=hostname):
            found["trusted"] = "yes"
    except ssl.SSLCertVerificationError as e:
        found["trusted"] = f"no: {e.verify_message}"
    except (OSError, ValueError):
        pass
    for name, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                          ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        with suppress(OSError, ValueError):
            with tls_context(version).wrap_socket(connect(), server_hostname=hostname):
                found["protocols"].append(name)
    return found


def certificate_matches(hostname: str, cn: str, san: list) -> bool:
    """True when the certificate is issued for this host name."""
    host = hostname.lower().rstrip(".")
    for name in san or [cn]:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and host.partition(".")[2] == name[2:]:
            return True
    return False


def tls_hints(result: dict) -> list[str]:
    """Risk hints from the certificate and protocol of one result."""
    cert, hints = result.get("tls") or {}, []
    if not result["tls_version"]:
        return hints
    old = [p for p in OLD_PROTOCOLS
           if p == result["tls_version"] or p in cert.get("protocols", [])]
    if old:
        hints.append(f"⚠ Outdated protocol accepted: {', '.join(old)}")
    if not cert:
        return hints
    days = cert["days_left"]
    if days < 0:
        hints.append(f"🔴 Certificate expired on {result['expires'][:10]}")
    elif days <= CERT_WARN_DAYS:
        hints.append(f"⚠ Certificate expires in {days} day(s)")
    if cert["not_before"] > datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"):
        hints.append(f"⚠ Certificate is not valid before {cert['not_before'][:10]}")
    if cert["self_signed"]:
        hints.append("⚠ Self-signed certificate")
    elif cert.get("trusted", "").startswith("no") and days >= 0:
        hints.append(f"⚠ Certificate not trusted ({cert['trusted'][4:]})")
    if re.match(r"md5|sha1", cert["signature"]) and not cert["self_signed"]:
        hints.append(f"⚠ Weak certificate signature: {cert['signature']}")
    m = re.match(r"RSA (\d+)", cert["key"])
    if m and int(m.group(1)) < 2048:
        hints.append(f"⚠ Weak certificate key: {cert['key']}")
    is_ip = re.fullmatch(r"[\d.]+", result["host"])   # certificates name hosts, not IPs
    if not is_ip and not certificate_matches(result["host"], result["cn"], cert["san"]):
        hints.append(f"⚠ Certificate is for {', '.join(cert['san'][:3]) or result['cn'] or 'another name'}")
    return hints
