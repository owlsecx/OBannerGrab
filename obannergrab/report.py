from .deps import csv, datetime, html, io, ipaddress, json, re
from .constants import DEV, SITE, TOOL_NAME, VERSION

# ══════════════════════════════════════════════════════════════════════════
#  REPORTS & COMPARISON
# ══════════════════════════════════════════════════════════════════════════

SEVERITIES = ("high", "medium", "info")


def hint_severity(hint: str) -> str:
    return "high" if hint.startswith("🔴") else "medium" if hint.startswith("⚠") else "info"


def _hint_text(hint: str) -> str:
    return hint.lstrip("🔴⚠ℹ ").strip()


def _result_order(r: dict) -> tuple:
    try:
        return (0, int(ipaddress.ip_address(r["host"])), "", int(r["port"]))
    except ValueError:
        return (1, 0, r["host"], int(r["port"]))


def is_open(r: dict) -> bool:
    return r["status"].startswith("open")


def build_report(results: list, target: str, elapsed: float = 0.0,
                 unresolved: list = (), stopped: bool = False) -> dict:
    """Everything a report needs, in one JSON-ready dictionary."""
    rows   = sorted(results, key=_result_order)
    opened = [r for r in rows if is_open(r)]
    count  = lambda status: sum(1 for r in rows if r["status"] == status)
    services: dict = {}
    for r in opened:
        services[r["service"]] = services.get(r["service"], 0) + 1
    return {
        "tool": TOOL_NAME, "version": VERSION, "dev": DEV, "site": SITE,
        "exported": datetime.now().isoformat(timespec="seconds"),
        "target": target, "elapsed": round(elapsed, 2), "stopped": stopped,
        "unresolved": list(unresolved),
        "summary": {
            "hosts": len({r["host"] for r in rows}),
            "hosts_with_open_ports": len({r["host"] for r in opened}),
            "scanned": len(rows), "open": len(opened), "tls": count("open-ssl"),
            "closed": count("closed"), "timeout": count("timeout"), "error": count("error"),
            "risks": {s: sum(1 for r in opened for h in r["hints"] if hint_severity(h) == s)
                      for s in SEVERITIES},
            "services": dict(sorted(services.items(), key=lambda x: (-x[1], x[0]))),
        },
        "results": [{k: v for k, v in r.items() if k != "hints"} | {"risk_hints": r["hints"]}
                    for r in rows],
    }


def load_report(path: str) -> dict:
    """Read a saved JSON report; raises ValueError for anything else."""
    with open(path, encoding="utf-8") as f:
        try:
            report = json.load(f)
        except ValueError as e:
            raise ValueError(f"{path} is not a JSON file ({e})")
    if (not isinstance(report, dict) or report.get("tool") != TOOL_NAME
            or not isinstance(report.get("results"), list)):
        raise ValueError(f"{path} is not a {TOOL_NAME} JSON report")
    return report


# ── Plain exports ─────────────────────────────────────────────────────────

def report_json(rep: dict) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=False) + "\n"


def _csv_safe(value) -> str:
    """Stop spreadsheets from running banner text as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def report_csv(rep: dict) -> str:
    fields = ["host", "port", "service", "status", "banner", "fingerprint",
              "tls_version", "cipher", "cn", "expires", "ts"]
    extra  = ["issuer", "days_left", "key", "signature", "trusted", "san", "protocols"]
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(fields + ["risk_hints"] + extra)
    for r in rep["results"]:
        cert = r.get("tls") or {}
        more = [" ".join(v) if isinstance(v, list) else v for v in (cert.get(k, "") for k in extra)]
        w.writerow([_csv_safe(r.get(k, "")) for k in fields]
                   + ["; ".join(r["risk_hints"])] + [str(more[0]) and _csv_safe(more[0]), *more[1:]])
    return buf.getvalue()


def _summary_lines(rep: dict) -> list[tuple]:
    s, risks = rep["summary"], rep["summary"]["risks"]
    lines = [
        ("Target",  rep["target"]),
        ("Date",    rep["exported"].replace("T", " ")),
        ("Scanned", f"{s['scanned']} port(s) on {s['hosts']} host(s) in {rep['elapsed']}s"),
        ("Open",    f"{s['open']} on {s['hosts_with_open_ports']} host(s), {s['tls']} with TLS"),
        ("Other",   f"{s['closed']} closed, {s['timeout']} timeout, {s['error']} error"),
        ("Risks",   f"{risks['high']} high, {risks['medium']} medium, {risks['info']} info"),
    ]
    if rep["unresolved"]:
        lines.append(("Unresolved", ", ".join(rep["unresolved"])))
    if rep["stopped"]:
        lines.append(("Note", "the scan was stopped before it finished"))
    return lines


def _tls_lines(r: dict) -> list[tuple]:
    """Label / value pairs describing the TLS side of one result."""
    cert = r.get("tls") or {}
    days = cert.get("days_left")
    pairs = [
        ("Protocol",    r.get("tls_version")),
        ("Accepts",     ", ".join(cert.get("protocols", []))),
        ("Cipher",      r.get("cipher")),
        ("Issued to",   r.get("cn")),
        ("Names",       ", ".join(cert.get("san", []))),
        ("Issued by",   cert.get("issuer")),
        ("Valid from",  cert.get("not_before")),
        ("Expires",     r.get("expires") and r["expires"]
                        + (f"  ({days} days left)" if days is not None and days >= 0 else "")),
        ("Trusted",     cert.get("trusted")),
        ("Key",         cert.get("key")),
        ("Signature",   cert.get("signature")),
        ("SHA-256",     cert.get("sha256")),
    ]
    return [(k, v) for k, v in pairs if v]


def report_txt(rep: dict) -> str:
    opened = [r for r in rep["results"] if is_open(r)]
    lines  = [f"{TOOL_NAME} {VERSION}  ·  {DEV}  ·  {SITE}", "=" * 70]
    lines += [f"{k:<11}: {v}" for k, v in _summary_lines(rep)]
    lines += ["", f"── OPEN PORTS ({len(opened)}) " + "─" * 50]
    for r in opened:
        lines.append(f"  {r['host']}:{r['port']}  {r['service']}  {r['status']}"
                     + (f"  [{r['fingerprint']}]" if r["fingerprint"] else ""))
        lines.append(f"      {r['banner']}")
        lines += [f"      {h}" for h in r["risk_hints"]]
        lines += [f"      {k:<10}: {v}" for k, v in _tls_lines(r)]
    others = [r for r in rep["results"] if not is_open(r) and r["status"] != "closed"]
    if others:
        lines += ["", f"── TIMEOUTS AND ERRORS ({len(others)}) " + "─" * 40]
        lines += [f"  {r['host']}:{r['port']}  {r['service']}  {r['status']}  {r['banner']}".rstrip()
                  for r in others]
    return "\n".join(lines) + "\n"


def _md(value) -> str:
    return re.sub(r"([|\\`<])", r"\\\1", str(value))


def report_md(rep: dict) -> str:
    opened = [r for r in rep["results"] if is_open(r)]
    out  = [f"# {TOOL_NAME} — service report", ""]
    out += [f"- **{k}:** {_md(v)}" for k, v in _summary_lines(rep)]
    out += ["", "## Open ports", "", "| Host | Port | Service | Version | Banner | Risks |",
            "|---|---|---|---|---|---|"]
    out += [f"| {_md(r['host'])} | {r['port']} | {r['service']} | {_md(r['fingerprint'])} "
            f"| {_md(r['banner'][:120])} | {_md('; '.join(r['risk_hints']))} |" for r in opened]
    secure = [r for r in opened if r.get("tls_version")]
    if secure:
        out += ["", "## TLS", "", "| Host | Protocol | Issued to | Issued by | Expires | Key | Trusted |",
                "|---|---|---|---|---|---|---|"]
        for r in secure:
            c = r.get("tls") or {}
            out.append("| " + " | ".join(_md(v) for v in (
                f"{r['host']}:{r['port']}", r["tls_version"], r["cn"], c.get("issuer", ""),
                r["expires"][:10], c.get("key", ""), c.get("trusted", ""))) + " |")
    return "\n".join(out) + "\n"


# ── HTML ──────────────────────────────────────────────────────────────────

SEVERITY_HEX = {"high": "#d03b3b", "medium": "#d9822b", "info": "#8a8984"}

HTML_STYLE = """
:root{--bg:#f4f4f2;--surface:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--muted:#6f6e69;--line:#e2e1dc;--brand:#0e7c86;--chip:#efeeea}
@media (prefers-color-scheme:dark){:root{--bg:#111110;--surface:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--muted:#98978f;--line:#2e2e2b;--brand:#3fc1cc;--chip:#262624}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 48px}h1{margin:0;font-size:22px}h1 span{color:var(--brand)}
h2{font-size:16px;margin:26px 0 10px}.meta{color:var(--ink2);font-size:13px;margin:6px 0 20px}.meta b{color:var(--ink)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile,.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--ink2);font-size:12px}.tile .v{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}.tile .s{color:var(--muted);font-size:12px}
.bar{display:grid;grid-template-columns:110px 1fr 48px;align-items:center;gap:10px;margin:6px 0;font-size:13px}
.bar i{display:block;height:12px;border-radius:0 4px 4px 0;background:var(--brand);min-width:2px}.bar b{text-align:right;font-weight:400;font-variant-numeric:tabular-nums}
.tools{display:flex;gap:8px;margin-bottom:10px}.tools input{flex:1;background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600;white-space:nowrap}table.sort th{cursor:pointer;user-select:none}tr:last-child td{border-bottom:0}
td.n{white-space:nowrap;font-variant-numeric:tabular-nums}td.b{font-family:ui-monospace,Consolas,monospace;font-size:12px;overflow-wrap:anywhere;min-width:220px}
.chip{display:inline-flex;align-items:center;gap:6px;background:var(--chip);border-radius:12px;padding:2px 9px;font-size:12px;margin:0 4px 4px 0}
.chip::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}
footer{color:var(--muted);font-size:12px;margin-top:26px}
@media print{.tools{display:none}body{background:#fff}}
"""

HTML_SCRIPT = """
document.querySelectorAll('table.sort').forEach(function(t){var b=t.tBodies[0];
t.querySelectorAll('th').forEach(function(h,i){var up=false;h.addEventListener('click',function(){up=!up;
Array.from(b.rows).sort(function(x,y){var c=x.cells[i].textContent.localeCompare(y.cells[i].textContent,undefined,{numeric:true});return up?c:-c})
.forEach(function(r){b.appendChild(r)})})})});
var q=document.getElementById('q');if(q)q.addEventListener('input',function(){var s=q.value.toLowerCase();
document.querySelectorAll('#ports tbody tr').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(s)<0?'none':''})});
"""


def _html_page(title: str, meta: list[tuple], body: str) -> str:
    """One self-contained page: no external files, light and dark themes."""
    e = html.escape
    info = "<br>".join(f"{e(k)}: <b>{e(str(v))}</b>" for k, v in meta)
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{TOOL_NAME} — {e(title)}</title><style>{HTML_STYLE}</style></head><body><main>\n"
            f'<h1><span>{TOOL_NAME}</span> — {e(title)}</h1><div class="meta">{info}</div>\n{body}\n'
            f"<footer>{TOOL_NAME} {VERSION} · {DEV} · {SITE} — authorised security testing only. "
            f"Risk hints come from banners and certificates; confirm them before acting.</footer>\n"
            f"</main><script>{HTML_SCRIPT}</script></body></html>\n")


def _html_tiles(tiles: list[tuple]) -> str:
    return '<section class="tiles">' + "".join(
        f'<div class="tile"><div class="k">{html.escape(k)}</div><div class="v">{v}</div>'
        f'<div class="s">{html.escape(s)}</div></div>' for k, v, s in tiles) + "</section>\n"


def _html_table(headers: list[str], rows: list[list[str]], ident: str = "") -> str:
    """rows hold ready HTML cells ('<td>…</td>')."""
    return (f'<div class="wrap"><table class="sort" id="{ident}"><thead><tr>'
            + "".join(f"<th>{h}</th>" for h in headers) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(r) + "</tr>\n" for r in rows) + "</tbody></table></div>\n")


def _html_hints(hints: list[str]) -> str:
    return "".join(f'<span class="chip" style="--c:{SEVERITY_HEX[hint_severity(h)]}">'
                   f"{html.escape(_hint_text(h))}</span>" for h in hints)


def report_html(rep: dict) -> str:
    e, s = html.escape, rep["summary"]
    opened = [r for r in rep["results"] if is_open(r)]
    risks  = s["risks"]
    body = _html_tiles([
        ("Open ports", s["open"], f"on {s['hosts_with_open_ports']} of {s['hosts']} host(s)"),
        ("High risk", risks["high"], "need attention first"),
        ("Medium risk", risks["medium"], "review"),
        ("TLS services", s["tls"], "with certificate details"),
        ("Scanned", s["scanned"], f"{s['closed']} closed · {s['timeout']} timeout · {s['error']} error"),
    ])
    if s["services"]:
        top = max(s["services"].values())
        body += '<h2>Open ports by service</h2><div class="card">' + "".join(
            f'<div class="bar"><span>{e(k)}</span><span><i style="width:{n * 100 / top:.1f}%"></i></span><b>{n}</b></div>'
            for k, n in list(s["services"].items())[:15]) + "</div>\n"
    risky = sorted(((SEVERITIES.index(hint_severity(h)), r, h) for r in opened for h in r["risk_hints"]),
                   key=lambda x: x[0])
    if risky:
        body += "<h2>Risks</h2>" + _html_table(["Severity", "Where", "Service", "Finding"], [[
            f'<td class="n"><span class="chip" style="--c:{SEVERITY_HEX[SEVERITIES[i]]}">{SEVERITIES[i]}</span></td>',
            f'<td class="n">{e(r["host"])}:{r["port"]}</td>', f"<td>{e(r['fingerprint'] or r['service'])}</td>",
            f"<td>{e(_hint_text(h))}</td>"] for i, r, h in risky])
    body += (f'<h2>Open ports</h2><div class="tools"><input id="q" type="search" '
             f'placeholder="Filter by host, port, service, banner…" aria-label="Filter"></div>')
    body += _html_table(["Host", "Port", "Service", "Version", "Banner", "Risks"], [[
        f'<td class="n">{e(r["host"])}</td>', f'<td class="n">{r["port"]}</td>',
        f"<td>{e(r['service'])}{' · TLS' if r['status'] == 'open-ssl' else ''}</td>",
        f"<td>{e(r['fingerprint'])}</td>", f'<td class="b">{e(r["banner"])}</td>',
        f"<td>{_html_hints(r['risk_hints'])}</td>"] for r in opened], "ports")
    secure = [r for r in opened if r.get("tls_version")]
    if secure:
        body += "<h2>TLS certificates</h2>" + _html_table(["Where", "Details"], [[
            f'<td class="n">{e(r["host"])}:{r["port"]}</td>',
            '<td class="b">' + "<br>".join(f"{e(k)}: {e(str(v))}" for k, v in _tls_lines(r)) + "</td>"]
            for r in secure])
    others = [r for r in rep["results"] if r["status"] in ("timeout", "error")]
    if others:
        body += "<h2>Timeouts and errors</h2>" + _html_table(["Host", "Port", "Service", "Status", "Detail"], [[
            f'<td class="n">{e(r["host"])}</td>', f'<td class="n">{r["port"]}</td>', f"<td>{e(r['service'])}</td>",
            f"<td>{e(r['status'])}</td>", f'<td class="b">{e(r["banner"])}</td>'] for r in others[:500]])
        if len(others) > 500:
            body += f"<p>{len(others) - 500} more in the JSON and CSV exports.</p>"
    return _html_page("service report", _summary_lines(rep)[:3] + _summary_lines(rep)[6:], body)


REPORT_WRITERS = {"txt": report_txt, "json": report_json, "csv": report_csv,
                  "md": report_md, "html": report_html}


# ── Comparison of two saved scans ─────────────────────────────────────────

def _steady(banner: str) -> str:
    """Banner without dates and times, which change on every connection."""
    banner = re.sub(r"\d{1,2}:\d{2}(:\d{2})?", "", banner)
    return re.sub(r"\b(\d{1,2} \w{3} \d{4}|\w{3} \w{3} +\d{1,2}|\d{4}-\d{2}-\d{2}|\w{3},)", "", banner)


def _row_changes(old: dict, new: dict) -> list[str]:
    """What is different between two results of the same open port."""
    changes = []
    if old["status"] != new["status"]:
        changes.append(f"status: {old['status']} → {new['status']}")
    if old["fingerprint"] != new["fingerprint"]:
        changes.append(f"version: {old['fingerprint'] or '(none)'} → {new['fingerprint'] or '(none)'}")
    elif _steady(old["banner"]) != _steady(new["banner"]):
        changes.append(f"banner: {old['banner'][:80]} → {new['banner'][:80]}")
    if old.get("tls_version") != new.get("tls_version"):
        changes.append(f"protocol: {old.get('tls_version') or '(none)'} → {new.get('tls_version') or '(none)'}")
    a, b = (r.get("tls") or {} for r in (old, new))
    if a.get("sha256") and b.get("sha256") and a["sha256"] != b["sha256"]:
        changes.append(f"certificate replaced: expires {old['expires'][:10]} → {new['expires'][:10]}")
    before, after = ({re.sub(r"\d+ day", "N day", h) for h in r["risk_hints"]} for r in (old, new))
    changes += [f"new risk: {_hint_text(h)}" for h in sorted(after - before)]
    changes += [f"risk gone: {_hint_text(h)}" for h in sorted(before - after)]
    return changes


def compare_reports(old: dict, new: dict) -> dict:
    """Opened, closed and changed ports between two scans."""
    a, b = ({(r["host"], r["port"]): r for r in rep["results"]} for rep in (old, new))
    diff = {"tool": TOOL_NAME, "version": VERSION, "type": "comparison",
            "old": f"{old['target']} ({old['exported'][:19]})",
            "new": f"{new['target']} ({new['exported'][:19]})",
            "opened": [], "closed": [], "changed": [], "not_scanned": []}
    for key, r in b.items():
        before = a.get(key)
        if is_open(r) and not (before and is_open(before)):
            diff["opened"].append({"host": r["host"], "port": r["port"], "service": r["service"],
                                   "detail": r["fingerprint"] or r["banner"], "risk_hints": r["risk_hints"],
                                   "before": before["status"] if before else "not scanned"})
        elif is_open(r):
            changes = _row_changes(before, r)
            if changes:
                diff["changed"].append({"host": r["host"], "port": r["port"],
                                        "service": r["service"], "changes": changes})
    for key, r in a.items():
        if is_open(r):
            row = {"host": r["host"], "port": r["port"], "service": r["service"],
                   "detail": r["fingerprint"] or r["banner"]}
            if key not in b:
                diff["not_scanned"].append(row)
            elif not is_open(b[key]):
                diff["closed"].append(row | {"now": b[key]["status"]})
    for name in ("opened", "closed", "changed", "not_scanned"):
        diff[name].sort(key=_result_order)
    return diff


DIFF_TITLES = {"opened": "Newly open", "closed": "No longer open",
               "changed": "Changed", "not_scanned": "Open before, not scanned now"}


def _diff_text(kind: str, row: dict) -> str:
    if kind == "changed":
        return "; ".join(row["changes"])
    note = {"opened": f"before: {row.get('before')}", "closed": f"now: {row.get('now')}"}.get(kind, "")
    return f"{row['detail']}" + (f"  ({note})" if note else "")


def diff_txt(diff: dict) -> str:
    lines = [f"{TOOL_NAME} {VERSION} — comparison", f"Old: {diff['old']}", f"New: {diff['new']}"]
    for kind, title in DIFF_TITLES.items():
        lines += ["", f"── {title.upper()} ({len(diff[kind])}) " + "─" * 40]
        for r in diff[kind]:
            lines.append(f"  {r['host']}:{r['port']}  {r['service']}  {_diff_text(kind, r)}")
            lines += [f"      {h}" for h in r.get("risk_hints", [])]
    return "\n".join(lines) + "\n"


def diff_csv(diff: dict) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(["change", "host", "port", "service", "detail"])
    for kind in DIFF_TITLES:
        for r in diff[kind]:
            w.writerow([kind, _csv_safe(r["host"]), r["port"], r["service"], _csv_safe(_diff_text(kind, r))])
    return buf.getvalue()


def diff_md(diff: dict) -> str:
    out = [f"# {TOOL_NAME} — comparison", "", f"- **Old:** {_md(diff['old'])}", f"- **New:** {_md(diff['new'])}"]
    for kind, title in DIFF_TITLES.items():
        out += ["", f"## {title} ({len(diff[kind])})", ""]
        if diff[kind]:
            out += ["| Host | Port | Service | Detail |", "|---|---|---|---|"]
            out += [f"| {_md(r['host'])} | {r['port']} | {r['service']} | {_md(_diff_text(kind, r))} |"
                    for r in diff[kind]]
    return "\n".join(out) + "\n"


def diff_html(diff: dict) -> str:
    e = html.escape
    body = _html_tiles([(title, len(diff[kind]), "port(s)") for kind, title in DIFF_TITLES.items()])
    for kind, title in DIFF_TITLES.items():
        if diff[kind]:
            body += f"<h2>{title}</h2>" + _html_table(["Host", "Port", "Service", "Detail"], [[
                f'<td class="n">{e(r["host"])}</td>', f'<td class="n">{r["port"]}</td>',
                f"<td>{e(r['service'])}</td>",
                f'<td class="b">{e(_diff_text(kind, r))}<br>{_html_hints(r.get("risk_hints", []))}</td>']
                for r in diff[kind]])
    if not any(diff[k] for k in DIFF_TITLES):
        body += "<h2>No differences between the two scans</h2>"
    return _html_page("scan comparison", [("Old", diff["old"]), ("New", diff["new"])], body)


DIFF_WRITERS = {"txt": diff_txt, "json": report_json, "csv": diff_csv,
                "md": diff_md, "html": diff_html}
