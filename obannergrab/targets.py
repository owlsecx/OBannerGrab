from .deps import ipaddress, re
from .constants import MAX_CIDR_HOSTS

# ══════════════════════════════════════════════════════════════════════════
#  PORT RANGE PARSER
# ══════════════════════════════════════════════════════════════════════════

def parse_ports(raw: str) -> list[int]:
    """Parse comma-separated ports and ranges (e.g. '22,80,100-200')."""
    ports = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            try:
                lo, hi = int(parts[0]), int(parts[1])
                if 1 <= lo <= hi <= 65535:
                    ports.update(range(lo, hi + 1))
            except ValueError:
                pass
        elif token.isdigit():
            p = int(token)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


# ══════════════════════════════════════════════════════════════════════════
#  TARGET EXPANDER  (CIDR / range / single)
# ══════════════════════════════════════════════════════════════════════════

def expand_targets(raw: str, max_hosts: int = MAX_CIDR_HOSTS) -> list[str]:
    """Return a list of IPs/hostnames from raw input."""
    raw = raw.strip()
    # CIDR
    try:
        net = ipaddress.ip_network(raw, strict=False)
        hosts = list(net.hosts())
        if not hosts:
            hosts = [net.network_address]
        if len(hosts) > max_hosts:
            raise ValueError(
                f"CIDR expands to {len(hosts)} hosts (max {max_hosts}). "
                "Use a tighter subnet or raise MAX_CIDR_HOSTS."
            )
        return [str(h) for h in hosts]
    except ValueError as e:
        if "CIDR expands" in str(e):
            raise
        pass
    # IP range: 192.168.1.1-20
    m = re.match(r"^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$", raw)
    if m:
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        return [f"{prefix}{i}" for i in range(lo, hi + 1) if i <= 255]
    # Comma-separated
    if "," in raw:
        return [t.strip() for t in raw.split(",") if t.strip()]
    return [raw]
