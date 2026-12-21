from .deps import argparse, datetime, sys
from .constants import TOOL_NAME, VERSION
from .gui import OBannerGrabApp
from .probe import check_cve_hints, fingerprint_banner
from .targets import expand_targets, parse_ports

# ══════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="OBannerGrab — Service Banner & Version Probe (OWL)",
    )
    p.add_argument("--version", "-V", action="version",
                   version=f"{TOOL_NAME} v{VERSION}")
    p.add_argument("--smoke-test", action="store_true",
                   help="Run offline parser/fingerprint checks and exit")
    return p.parse_args(argv)


def _smoke_test() -> int:
    assert parse_ports("80,443,1000-1002") == [80, 443, 1000, 1001, 1002]
    assert expand_targets("10.0.0.1-3") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    try:
        expand_targets("10.0.0.0/8")
        print("FAIL: expected CIDR cap"); return 1
    except ValueError:
        pass
    fp = fingerprint_banner("SSH-2.0-OpenSSH_7.4", 22)
    assert "OpenSSH" in fp or "SSH" in fp
    hints = check_cve_hints("OpenSSH_7.4")
    assert hints
    print(f"{TOOL_NAME} v{VERSION} smoke-test OK")
    print("  parse_ports OK · expand_targets OK · fingerprint OK · cve hints OK")
    return 0


# ══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════

def main(argv=None):
    args = parse_args(argv)
    if args.smoke_test:
        sys.exit(_smoke_test())
    app = OBannerGrabApp()
    app.mainloop()
