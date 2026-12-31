from .deps import ipaddress, re
from .constants import MAX_CIDR_HOSTS

# ══════════════════════════════════════════════════════════════════════════
#  PORT RANGE PARSER
# ══════════════════════════════════════════════════════════════════════════

def parse_ports(raw: str, strict: bool = False) -> list[int]:
    """Parse comma-separated ports and ranges (e.g. '22,80,100-200').

    Wrong entries are skipped, or raise ValueError when strict is set.
    """
    ports = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        m  = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", token)
        lo = int(m.group(1)) if m else 0
        hi = int(m.group(2) or lo) if m else 0
        if 1 <= lo <= hi <= 65535:
            ports.update(range(lo, hi + 1))
        elif strict:
            raise ValueError(f"Invalid port or range: {token}")
    return sorted(ports)


# ══════════════════════════════════════════════════════════════════════════
#  TARGET EXPANDER  (CIDR / range / single)
# ══════════════════════════════════════════════════════════════════════════

def _expand_one(part: str, max_hosts: int) -> list[str]:
    """Expand one CIDR, last-octet range, address or hostname."""
    try:
        net = ipaddress.ip_network(part, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.version == 6:
            raise ValueError(f"IPv6 targets are not supported: {part}")
        # Check the size first: listing a huge network freezes the tool
        if net.num_addresses - 2 > max_hosts:
            raise ValueError(
                f"CIDR expands to {net.num_addresses - 2} hosts (max {max_hosts}). "
                "Use a tighter subnet or raise MAX_CIDR_HOSTS."
            )
        return [str(h) for h in net.hosts()] or [str(net.network_address)]
    # IP range: 192.168.1.1-20
    m = re.match(r"^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$", part)
    if m:
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        if not lo <= hi <= 255:
            raise ValueError(f"Invalid IP range: {part}")
        return [f"{prefix}{i}" for i in range(lo, hi + 1)]
    return [part]


def expand_targets(raw: str, max_hosts: int = MAX_CIDR_HOSTS) -> list[str]:
    """Return unique IPs/hostnames from a comma-separated target list."""
    hosts = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            hosts.extend(_expand_one(part, max_hosts))
    hosts = list(dict.fromkeys(hosts))
    if len(hosts) > max_hosts:
        raise ValueError(f"Targets expand to {len(hosts)} hosts (max {max_hosts}).")
    return hosts
