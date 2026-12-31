from .deps import argparse, os, re, shutil, signal, sys, threading, time
from .constants import DEFAULT_PORTS, DEFAULT_TIMEOUT, MAX_THREADS, PORT_PRESETS, SITE, TOOL_NAME, VERSION
from .report import DIFF_TITLES, DIFF_WRITERS, REPORT_WRITERS, SEVERITIES, _diff_text, build_report, compare_reports, hint_severity, is_open, load_report
from .scanner import ScanOptions, Scanner
from .targets import expand_targets, parse_ports

# ══════════════════════════════════════════════════════════════════════════
#  COMMAND LINE
# ══════════════════════════════════════════════════════════════════════════

PRESET_KEYS = {re.sub(r"\W", "", name).lower(): name for name in PORT_PRESETS}

CLI_EXAMPLES = f"""
examples:
  {TOOL_NAME}                                    open the window
  {TOOL_NAME} 192.168.1.10                       scan the default ports
  {TOOL_NAME} 10.0.0.0/24 -p 22,80,443 -o scan.html
  {TOOL_NAME} example.com --preset web --tls-deep
  {TOOL_NAME} -i hosts.txt -p 1-1024 -f json -o today.json
  {TOOL_NAME} --compare last-week.json today.json
  {TOOL_NAME} 10.0.0.5 --baseline last-week.json --fail-on high

exit codes:
  0  finished
  1  error (no target could be resolved, unreadable file, ...)
  2  wrong command line
  3  --fail-on was reached, or a comparison found newly open ports or new risks
  130  stopped with Ctrl+C (results so far are still reported)

{SITE} — authorised security testing only
"""


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog=TOOL_NAME, formatter_class=argparse.RawDescriptionHelpFormatter, epilog=CLI_EXAMPLES,
        description=f"{TOOL_NAME} {VERSION} — Service Banner & Version Probe. "
                    "Without arguments it opens the window.")
    g = p.add_argument_group("targets")
    g.add_argument("targets", nargs="*", metavar="TARGET", help="host, IP, CIDR or range (192.168.1.1-50)")
    g.add_argument("-i", "--input", metavar="FILE", help="read targets from a file, one per line ('-' = stdin)")
    g.add_argument("-p", "--ports", metavar="LIST", help=f"ports and ranges (default: {DEFAULT_PORTS})")
    g.add_argument("--preset", metavar="NAME", help="named port list: " + ", ".join(PRESET_KEYS))
    g = p.add_argument_group("scan")
    g.add_argument("-t", "--threads", type=int, default=20, metavar="N", help=f"1 to {MAX_THREADS} (default: 20)")
    g.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SEC",
                   help=f"per connection (default: {DEFAULT_TIMEOUT:g})")
    g.add_argument("--delay", type=float, default=0, metavar="MS", help="wait before each connection (default: 0)")
    g.add_argument("--tls", choices=("auto", "all", "off"), default="auto",
                   help="auto = known TLS ports, all = try every port, off = never (default: auto)")
    g.add_argument("--tls-deep", action="store_true",
                   help="also check certificate trust and accepted protocols (5 more connections per TLS port)")
    g.add_argument("--no-hints", action="store_true", help="no CVE and risk hints")
    g = p.add_argument_group("output")
    g.add_argument("-f", "--format", choices=list(REPORT_WRITERS), help="report format (default: from the -o name)")
    g.add_argument("-o", "--output", metavar="FILE", help="write the report to a file instead of the screen")
    g.add_argument("--show-closed", action="store_true", help="list closed ports on screen too")
    g.add_argument("-q", "--quiet", action="store_true", help="no progress and no notes")
    g.add_argument("--no-color", action="store_true", help="plain text")
    g = p.add_argument_group("comparison and automation")
    g.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"), help="compare two saved JSON reports")
    g.add_argument("--baseline", metavar="OLD", help="compare this scan with a saved JSON report")
    g.add_argument("--fail-on", choices=SEVERITIES, help="exit 3 when a risk of this severity or higher is found")
    g = p.add_argument_group("other")
    g.add_argument("--smoke-test", action="store_true", help="run offline checks and exit")
    g.add_argument("--version", "-V", action="version", version=f"{TOOL_NAME} v{VERSION}")
    args = p.parse_args(argv)

    scanning = bool(args.targets or args.input)
    if args.compare and (scanning or args.baseline):
        p.error("--compare works on two saved reports; use --baseline to compare a new scan")
    if not scanning and not args.compare and not args.smoke_test and (sys.argv[1:] if argv is None else argv):
        p.error("give a TARGET or --input")
    if args.ports and args.preset:
        p.error("use --ports or --preset, not both")
    if args.preset:
        key = re.sub(r"\W", "", args.preset).lower()
        if key not in PRESET_KEYS:
            p.error(f"unknown preset {args.preset!r} (choose from {', '.join(PRESET_KEYS)})")
        args.ports = PORT_PRESETS[PRESET_KEYS[key]]
    if not 1 <= args.threads <= MAX_THREADS:
        p.error(f"--threads must be 1 to {MAX_THREADS}")
    if not 0 < args.timeout <= 300:
        p.error("--timeout must be above 0 and at most 300")
    if not 0 <= args.delay <= 5000:
        p.error("--delay must be 0 to 5000")
    if args.output and not args.format:
        ext = os.path.splitext(args.output)[1].lower().lstrip(".")
        args.format = {"htm": "html", "markdown": "md", "text": "txt"}.get(ext, ext)
        if args.format not in REPORT_WRITERS:
            p.error(f"cannot tell the format of {args.output!r}; add --format")
    return args


class _Screen:
    """Report text on stdout, progress and notes on stderr."""

    def __init__(self, args):
        self.quiet = args.quiet
        self.color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
        self.live  = sys.stderr.isatty() and not args.quiet
        self.width = shutil.get_terminal_size((120, 24)).columns if sys.stdout.isatty() else 10_000
        self._last = 0.0

    def paint(self, text, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color and code else str(text)

    def note(self, text: str, error: bool = False):
        if error or not self.quiet:
            self.clear_line()
            print(f"{TOOL_NAME}: {text}", file=sys.stderr)

    def clear_line(self):
        if self.live:
            print("\r\033[K", end="", file=sys.stderr, flush=True)

    def progress(self, done: int, total: int, opened: int):
        now = time.time()
        if self.live and (now - self._last > 0.1 or done == total):
            self._last = now
            print(f"\r\033[K  {done}/{total} probed · {opened} open", end="", file=sys.stderr, flush=True)

    def table(self, headers: list[str], rows: list[list[tuple]]):
        """rows hold (text, colour) cells; the last column takes the space left."""
        sizes = [max([len(h)] + [len(str(r[i][0])) for r in rows]) for i, h in enumerate(headers)]
        room  = self.width - sum(sizes[:-1]) - 2 * len(headers) - 2
        sizes[-1] = max(20, min(sizes[-1], room))
        print("  " + self.paint("  ".join(h.ljust(n) for h, n in zip(headers, sizes)).rstrip(), "1;36"))
        for r in rows:
            cells = []
            for (text, code), n in zip(r, sizes):
                text = str(text) if len(str(text)) <= n else str(text)[:n - 1] + "…"
                cells.append(self.paint(text.ljust(n), code))
            print("  " + "  ".join(cells).rstrip())


SEVERITY_ANSI = {"high": "1;91", "medium": "93", "info": "2"}


def _print_report(screen: _Screen, rep: dict, show_closed: bool):
    rows = [r for r in rep["results"] if is_open(r) or (show_closed and r["status"] == "closed")
            or r["status"] == "error"]
    if rows:
        colors = {"open": "92", "open-ssl": "95", "closed": "2", "error": "91"}
        screen.table(["HOST", "PORT", "SERVICE", "STATUS", "VERSION", "BANNER"], [[
            (r["host"], ""), (r["port"], ""), (r["service"], ""), (r["status"], colors[r["status"]]),
            (r["fingerprint"], "96"), (r["banner"], "")] for r in rows])
    else:
        print("  No open ports found.")
    secure = [r for r in rep["results"] if r.get("tls_version")]
    if secure:
        print("\n" + screen.paint("  TLS", "1;36"))
        for r in secure:
            cert = r.get("tls") or {}
            parts = [r["tls_version"], cert.get("key"), r["cn"] and f"for {r['cn']}",
                     cert.get("issuer") and f"by {cert['issuer']}",
                     r["expires"] and f"expires {r['expires'][:10]}",
                     cert.get("trusted") and ("trusted" if cert["trusted"] == "yes" else f"not trusted ({cert['trusted'][4:]})"),
                     cert.get("protocols") and "accepts " + ", ".join(cert["protocols"])]
            print(f"  {r['host']}:{r['port']}  " + " · ".join(p for p in parts if p))
    risky = [(SEVERITIES.index(hint_severity(h)), r, h) for r in rep["results"] for h in r["risk_hints"]]
    if risky:
        print("\n" + screen.paint("  RISKS", "1;36"))
        for i, r, h in sorted(risky, key=lambda x: x[0]):
            print(f"  {screen.paint(SEVERITIES[i].upper().ljust(6), SEVERITY_ANSI[SEVERITIES[i]])}  "
                  f"{r['host']}:{r['port']}  {h.lstrip('🔴⚠ℹ ')}")
    s = rep["summary"]
    print(f"\n  {s['open']} open · {s['closed']} closed · {s['timeout']} timeout · {s['error']} error"
          f"  —  {s['scanned']} probed on {s['hosts']} host(s) in {rep['elapsed']}s")


def _print_diff(screen: _Screen, diff: dict):
    print(f"  Old: {diff['old']}\n  New: {diff['new']}")
    colors = {"opened": "91", "closed": "92", "changed": "93", "not_scanned": "2"}
    for kind, title in DIFF_TITLES.items():
        if not diff[kind]:
            continue
        print("\n" + screen.paint(f"  {title.upper()} ({len(diff[kind])})", "1;36"))
        for r in diff[kind]:
            print(f"  {screen.paint(str(r['host']) + ':' + str(r['port']), colors[kind])}  "
                  f"{r['service']}  {_diff_text(kind, r)}")
            for h in r.get("risk_hints", []):
                print(f"      {h}")
    if not any(diff[k] for k in DIFF_TITLES):
        print("\n  No differences.")


def _write(screen: _Screen, text: str, path: str):
    if not path or path == "-":
        sys.stdout.write(text)
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        f.write(text)
    screen.note(f"report saved to {path}")


def _diff_alarm(diff: dict) -> bool:
    return bool(diff["opened"]) or any(c.startswith("new risk") for r in diff["changed"] for c in r["changes"])


def _read_targets(args) -> list[str]:
    parts = list(args.targets)
    if args.input:
        if args.input == "-":
            text = sys.stdin.read()
        else:
            with open(args.input, encoding="utf-8-sig") as f:
                text = f.read()
        parts += [ln.split("#")[0].strip() for ln in text.splitlines()]
    targets = expand_targets(",".join(parts))
    if not targets:
        raise ValueError("no targets given")
    return targets


def _scan(args, screen: _Screen, targets: list[str], ports: list[int]) -> dict:
    results, lock, total = [], threading.Lock(), len(targets) * len(ports)
    opened = 0

    def on_result(r):
        nonlocal opened
        with lock:
            results.append(r)
            opened += is_open(r)
            screen.progress(len(results), total, opened)

    scanner = Scanner(ScanOptions(
        threads=args.threads, timeout=args.timeout, delay=args.delay / 1000,
        ssl_auto=args.tls != "off", ssl_force=args.tls == "all",
        tls_deep=args.tls_deep, hints=not args.no_hints))
    pressed = []

    def on_interrupt(*_):
        # A second Ctrl+C can arrive while the first is still being handled
        if not pressed:
            pressed.append(True)
            scanner.stop.set()

    # Ctrl+C ends the scan, and what was found is still reported
    signal.signal(signal.SIGINT, on_interrupt)
    started = time.time()
    screen.note(f"scanning {len(targets)} host(s), {len(ports)} port(s), {total} probes")
    unresolved = scanner.run(targets, ports, on_result)
    screen.clear_line()
    for host in unresolved:
        screen.note(f"cannot resolve {host}", error=True)
    with lock:
        done = list(results)
    what = ", ".join(args.targets) or f"{len(targets)} host(s) from {args.input}"
    return build_report(done, what, time.time() - started, unresolved, scanner.stop.is_set())


def run_cli(args) -> int:
    """Command-line scan or comparison; returns the exit code."""
    screen = _Screen(args)
    try:
        if args.compare:
            old, new = (load_report(p) for p in args.compare)
            return _finish_diff(args, screen, compare_reports(old, new))
        ports    = parse_ports(args.ports or DEFAULT_PORTS, strict=True)
        targets  = _read_targets(args)
        baseline = load_report(args.baseline) if args.baseline else None
        if not ports:
            raise ValueError("no ports given")
        rep  = _scan(args, screen, targets, ports)
        code = 130 if rep["stopped"] else 1 if len(rep["unresolved"]) == len(targets) else 0
        if args.fail_on and not code:
            worst = SEVERITIES[:SEVERITIES.index(args.fail_on) + 1]
            code  = 3 if any(rep["summary"]["risks"][s] for s in worst) else 0
        if baseline:
            return _finish_diff(args, screen, compare_reports(baseline, rep)) or code
        if args.format:
            _write(screen, REPORT_WRITERS[args.format](rep), args.output)
        else:
            _print_report(screen, rep, args.show_closed)
        return code
    except BrokenPipeError:
        sys.stderr.close()
        return 0
    except (OSError, ValueError) as e:
        screen.note(str(e), error=True)
        return 1


def _finish_diff(args, screen: _Screen, diff: dict) -> int:
    if args.format:
        _write(screen, DIFF_WRITERS[args.format](diff), args.output)
    else:
        _print_diff(screen, diff)
    return 3 if _diff_alarm(diff) else 0
