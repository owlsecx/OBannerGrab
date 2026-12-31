from .deps import datetime, os, sys, tempfile, tk
from .constants import SERVICE_MAP, TOOL_NAME, VERSION
from .cli import parse_args, run_cli
from .probe import check_cve_hints, fingerprint_banner
from .report import DIFF_WRITERS, REPORT_WRITERS, build_report, compare_reports, load_report
from .targets import expand_targets, parse_ports
from .tls import certificate_matches

# ══════════════════════════════════════════════════════════════════════════
#  OFFLINE CHECKS
# ══════════════════════════════════════════════════════════════════════════

def _sample_result(port: int, status: str, banner: str = "") -> dict:
    return {"host": "10.0.0.1", "port": port, "service": SERVICE_MAP.get(port, "unknown"),
            "status": status, "banner": banner, "fingerprint": fingerprint_banner(banner, port),
            "hints": check_cve_hints(banner), "ts": datetime.now().isoformat(),
            "tls_version": "", "cipher": "", "cn": "", "expires": "", "tls": {}}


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
    assert certificate_matches("a.example.com", "", ["*.example.com"])
    assert not certificate_matches("a.b.example.com", "", ["*.example.com"])
    old = build_report([_sample_result(22, "open", "SSH-2.0-OpenSSH_7.4"),
                        _sample_result(80, "closed")], "10.0.0.1")
    new = build_report([_sample_result(22, "open", "SSH-2.0-OpenSSH_9.9"),
                        _sample_result(80, "open", "HTTP/1.1 200 OK")], "10.0.0.1")
    diff = compare_reports(old, new)
    assert [r["port"] for r in diff["opened"]] == [80]
    assert [r["port"] for r in diff["changed"]] == [22]
    assert all(write(new) for write in REPORT_WRITERS.values())
    assert all(write(diff) for write in DIFF_WRITERS.values())
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "report.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(REPORT_WRITERS["json"](new))
        assert load_report(path) == new
    print(f"{TOOL_NAME} v{VERSION} smoke-test OK")
    print("  ports OK · targets OK · fingerprint OK · risk hints OK · reports OK · comparison OK")
    return 0


# ══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════

def main(argv=None):
    args = parse_args(argv)
    if args.smoke_test:
        sys.exit(_smoke_test())
    if args.targets or args.input or args.compare:
        sys.exit(run_cli(args))
    if tk is None:
        sys.exit(f"{TOOL_NAME}: the window needs tkinter (python3-tk). "
                 f"The command line works without it: {TOOL_NAME} --help")
    from .gui import OBannerGrabApp
    try:
        app = OBannerGrabApp()
    except tk.TclError as e:
        sys.exit(f"{TOOL_NAME}: cannot open the window — a desktop session is required ({e}). "
                 f"The command line works without one: {TOOL_NAME} --help")
    app.mainloop()
