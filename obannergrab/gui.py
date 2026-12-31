from __future__ import annotations
from .deps import Any, Dict, Optional, datetime, filedialog, ipaddress, json, messagebox, os, platform, queue, scrolledtext, suppress, threading, time, tk, ttk
from .constants import BG, BORDER, CATEGORY, CY, CY2, DEFAULT_PORTS, DEFAULT_TIMEOUT, DEV, DM, FONT_BIG, FONT_BOLD, FONT_MONO, FONT_S, FONT_SMALL, FONT_STAT, FONT_TITLE, GR, MAX_THREADS, MG, OR, PINK, PORT_PRESETS, RD, SB, SB2, SETTINGS_PATH, SITE, SSL_PORTS, TOOL_NAME, VERSION, WH, YEAR, YL
from .progress import ScanProgress, _ts
from .report import DIFF_TITLES, DIFF_WRITERS, REPORT_WRITERS, _diff_text, _tls_lines, build_report, compare_reports, load_report
from .scanner import ScanOptions, Scanner
from .targets import expand_targets, parse_ports
from .tls import OLD_PROTOCOLS

# ══════════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ══════════════════════════════════════════════════════════════════════════

class OBannerGrabApp(tk.Tk if tk else object):

    def __init__(self):
        super().__init__()

        self.is_running    = False
        self._scanner      = Scanner(ScanOptions())
        self._target       = ""
        self._unresolved: list = []
        self._elapsed      = 0.0
        self.start_time    = 0.0
        self.results: list = []
        self._progress: Optional[ScanProgress] = None
        self._result_queue: queue.Queue = queue.Queue()
        self._filter_var   = tk.StringVar(value="All")
        self._search_var   = tk.StringVar()
        self._summary: Dict[str, Any] = {}

        self.tk.call("tk", "scaling", 1.0)
        self.title(f"{TOOL_NAME}  —  Service Banner & Version Probe  ·  {SITE}")
        self.configure(bg=BG)
        self._maximize()
        self.minsize(1000, 600)
        self.protocol("WM_DELETE_WINDOW", self._safe_exit)

        self._build_styles()
        self._build_ui()
        self._load_settings()
        self._start_queue_drain()

    # ──────────────────────────────────────────────────────────────────────
    def _maximize(self):
        sys = platform.system()
        if sys == "Linux":
            with suppress(Exception): self.attributes("-zoomed", True)
        elif sys == "Windows":
            with suppress(Exception): self.state("zoomed")
        elif sys == "Darwin":
            with suppress(Exception):
                self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")

    # ──────────────────────────────────────────────────────────────────────
    def _build_styles(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure(".", bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)
        # Treeview
        s.configure("Treeview",
            background=BG, foreground=WH, fieldbackground=BG,
            rowheight=26, font=FONT_S, borderwidth=0)
        s.configure("Treeview.Heading",
            background=SB2, foreground=YL, font=FONT_BOLD, relief="flat")
        s.map("Treeview",
            background=[("selected", "#1f6feb")],
            foreground=[("selected", WH)])
        # Notebook
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab",
            background=SB, foreground=DM, font=FONT_BOLD,
            padding=[14, 6], borderwidth=0)
        s.map("TNotebook.Tab",
            background=[("selected", BG)],
            foreground=[("selected", CY)])
        # Progress bar
        s.configure("OWL.Horizontal.TProgressbar",
            troughcolor=SB2, background=CY2, bordercolor=SB2,
            lightcolor=CY2, darkcolor=CY2,
            borderwidth=0, thickness=6)
        # Combobox
        s.configure("OWL.TCombobox",
            fieldbackground=BG, foreground=WH,
            selectbackground=BORDER, selectforeground=CY, arrowcolor=CY)
        s.map("OWL.TCombobox", fieldbackground=[("readonly", BG)])
        # Scrollbar
        s.configure("Vertical.TScrollbar",
            background=SB2, troughcolor=BG, arrowcolor=DM, borderwidth=0)
        s.configure("Horizontal.TScrollbar",
            background=SB2, troughcolor=BG, arrowcolor=DM, borderwidth=0)
        for bar in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            s.map(bar, background=[("disabled", SB2), ("active", BORDER)],
                  arrowcolor=[("disabled", BORDER)])

    # ──────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        self._build_statusbar()   # placed first so small screens keep it visible
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(side="left", fill="y")
        self._build_main(body)

    # ── HEADER ────────────────────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self, bg=SB, height=64)
        hdr.pack(fill="x"); hdr.pack_propagate(False)

        lf = tk.Frame(hdr, bg=SB); lf.pack(side="left", padx=18, pady=8)
        tk.Label(lf, text="◉ ", font=FONT_TITLE, fg=CY2, bg=SB).pack(side="left")
        tk.Label(lf, text=TOOL_NAME,
                 font=FONT_TITLE, fg=CY, bg=SB).pack(side="left")
        tk.Label(lf, text=f"  Service Banner & Version Probe  ·  v{VERSION}",
                 font=("Consolas", 11), fg=MG, bg=SB).pack(side="left", pady=8)

        rf = tk.Frame(hdr, bg=SB); rf.pack(side="right", padx=18)
        tk.Label(rf, text=f"{DEV}  ·  {SITE}  ·  {YEAR}",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="e")
        tk.Label(rf, text=f"Category: {CATEGORY}  ·  Platform: {platform.system()}",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="e")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    # ── SIDEBAR ───────────────────────────────────────────────────────────
    def _build_sidebar(self, parent):
        sb = tk.Frame(parent, bg=SB, width=290)
        sb.pack(side="left", fill="y"); sb.pack_propagate(False)

        # Scrollable sidebar
        canvas = tk.Canvas(sb, bg=SB, highlightthickness=0, bd=0)
        vscroll = ttk.Scrollbar(sb, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vscroll.set)
        vscroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=SB)
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _on_resize(e):
            canvas.itemconfigure(win_id, width=e.width)
        def _on_frame(e):
            canvas.configure(scrollregion=canvas.bbox("all"))
        canvas.bind("<Configure>", _on_resize)
        inner.bind("<Configure>", _on_frame)

        def _on_wheel(e):
            # Only when the pointer is over the sidebar, not the results
            if not str(e.widget).startswith(str(sb)):
                return
            delta = getattr(e, "delta", 0)
            if delta:
                canvas.yview_scroll(int(-1 * (delta / 120)), "units")
            else:
                # Linux X11
                if getattr(e, "num", None) == 4:
                    canvas.yview_scroll(-1, "units")
                elif getattr(e, "num", None) == 5:
                    canvas.yview_scroll(1, "units")
        canvas.bind_all("<MouseWheel>", _on_wheel)
        canvas.bind_all("<Button-4>", _on_wheel)
        canvas.bind_all("<Button-5>", _on_wheel)
        self._sidebar_canvas = canvas

        def sec(text, parent=inner):
            tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(10, 0))
            tk.Label(parent, text=f"  ┌─ {text}",
                     font=FONT_BOLD, fg=YL, bg=SB, padx=6).pack(anchor="w", pady=(2, 1))

        # ── TARGET ────────────────────────────────────────────────────────
        sec("TARGET")
        tf = tk.Frame(inner, bg=SB); tf.pack(fill="x", padx=14, pady=4)

        tk.Label(tf, text="Host / IP / CIDR / Range:",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_host = tk.StringVar(value="scanme.nmap.org")
        self._make_entry(tf, self._v_host).pack(fill="x", pady=2)

        tk.Label(tf, text="Ports  (comma-sep or ranges: 1-1024):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(6, 0))
        self._v_ports = tk.StringVar(value=DEFAULT_PORTS)
        self._make_entry(tf, self._v_ports).pack(fill="x", pady=2)

        # Port preset buttons
        sec("PORT PRESETS")
        pf = tk.Frame(inner, bg=SB); pf.pack(fill="x", padx=14, pady=4)
        for i, (lbl, ports) in enumerate(PORT_PRESETS.items()):
            col = i % 3
            row = i // 3
            if col == 0:
                row_frame = tk.Frame(pf, bg=SB)
                row_frame.pack(fill="x", pady=1)
            tk.Button(
                row_frame, text=lbl, font=FONT_SMALL,
                fg=CY, bg=SB2, relief="flat", cursor="hand2",
                highlightthickness=1, highlightbackground=BORDER,
                padx=4, pady=3,
                command=lambda p=ports: self._v_ports.set(p)
            ).pack(side="left", padx=2, fill="x", expand=True)

        # ── ENGINE OPTIONS ────────────────────────────────────────────────
        sec("ENGINE OPTIONS")
        ef = tk.Frame(inner, bg=SB); ef.pack(fill="x", padx=14, pady=4)

        tk.Label(ef, text=f"Threads  (1 – {MAX_THREADS}):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._v_threads = tk.IntVar(value=20)
        tk.Scale(ef, variable=self._v_threads,
                 from_=1, to=MAX_THREADS, orient="horizontal",
                 bg=SB, fg=CY, troughcolor=BG,
                 highlightthickness=0, sliderlength=14,
                 activebackground=CY, font=FONT_SMALL
                 ).pack(fill="x", pady=2)

        tk.Label(ef, text="Timeout  (seconds):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(4, 0))
        self._v_timeout = tk.StringVar(value=str(DEFAULT_TIMEOUT))
        self._make_entry(ef, self._v_timeout, width=8).pack(anchor="w", pady=2)

        # SSL toggle
        self._v_ssl_auto = tk.BooleanVar(value=True)
        self._chk(ef, "Auto SSL/TLS on known ports", self._v_ssl_auto).pack(anchor="w")

        self._v_ssl_force = tk.BooleanVar(value=False)
        self._chk(ef, "Force SSL on ALL ports", self._v_ssl_force).pack(anchor="w")

        self._v_tls_deep = tk.BooleanVar(value=False)
        self._chk(ef, "Deep TLS check (trust, protocols)", self._v_tls_deep).pack(anchor="w")

        self._v_cve = tk.BooleanVar(value=True)
        self._chk(ef, "Show CVE / risk hints", self._v_cve).pack(anchor="w")

        self._v_open_only = tk.BooleanVar(value=False)
        self._v_open_only.trace_add("write", lambda *_: self._refresh_tree())
        self._chk(ef, "Hide closed ports in results", self._v_open_only).pack(anchor="w")

        tk.Label(ef, text="Connect delay (ms, 0 = none):",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w", pady=(4, 0))
        self._v_delay_ms = tk.StringVar(value="0")
        self._make_entry(ef, self._v_delay_ms, width=8).pack(anchor="w", pady=2)

        # ── ACTIONS ───────────────────────────────────────────────────────
        sec("ACTIONS")
        af = tk.Frame(inner, bg=SB); af.pack(fill="x", padx=14, pady=6)

        self._btn_start = self._btn(af, "▶  START GRABBING", GR, self._start)
        self._btn_start.pack(fill="x", pady=2)

        self._btn_stop = self._btn(af, "■  STOP", RD, self._stop)
        self._btn_stop.pack(fill="x", pady=2)
        self._btn_stop.config(state="disabled")

        self._btn(af, "🗑  Clear Results", OR, self._clear).pack(fill="x", pady=2)
        self._btn(af, "⎘  Copy Open Ports", DM, self._copy_open).pack(fill="x", pady=2)

        # ── EXPORT ────────────────────────────────────────────────────────
        sec("EXPORT")
        xf = tk.Frame(inner, bg=SB); xf.pack(fill="x", padx=14, pady=6)
        for kind in ("HTML", "JSON", "CSV", "TXT", "MD"):
            self._btn(xf, f"💾  Export {kind}", DM,
                      lambda k=kind.lower(): self._export(k)).pack(fill="x", pady=2)
        self._btn(xf, "📋  Service Summary", DM, self._show_summary).pack(fill="x", pady=2)
        self._btn(xf, "⇄  Compare With Saved Scan", DM, self._compare).pack(fill="x", pady=2)

        # ── HELP ──────────────────────────────────────────────────────────
        sec("QUICK HELP")
        hf = tk.Frame(inner, bg=SB); hf.pack(fill="x", padx=14, pady=6)
        help_lines = [
            "• CIDR:  192.168.1.0/24",
            "• Range: 192.168.1.1-50",
            "• Ports: 80,443 or 1-1024",
            "• Green  = open",
            "• Purple = open SSL/TLS",
            "• Pink   = open with risk hint",
            "• Grey   = closed",
            "• Orange = timeout",
            "• Red    = error",
        ]
        for line in help_lines:
            tk.Label(hf, text=line, font=FONT_SMALL, fg=DM, bg=SB,
                     anchor="w").pack(anchor="w")

        tk.Frame(inner, bg=SB, height=20).pack()  # bottom padding

    # ── MAIN PANEL ────────────────────────────────────────────────────────
    def _build_main(self, parent):
        main = tk.Frame(parent, bg=BG)
        main.pack(side="left", fill="both", expand=True)

        # Stats bar
        stats = tk.Frame(main, bg=SB, height=72)
        stats.pack(fill="x"); stats.pack_propagate(False)
        self._stat: dict = {}
        for label, key, col in [
            ("SCANNED",  "scanned",  WH),
            ("OPEN",     "open",     GR),
            ("CLOSED",   "closed",   RD),
            ("ERRORS",   "errors",   OR),
            ("ELAPSED",  "elapsed",  CY),
            ("RATE",     "rate",     MG),
        ]:
            card = tk.Frame(stats, bg=SB2, relief="flat", bd=0)
            card.pack(side="left", expand=True, fill="both", padx=2, pady=4)
            tk.Label(card, text=label, font=FONT_SMALL, fg=DM, bg=SB2).pack(pady=(6, 0))
            lbl = tk.Label(card, text="—", font=FONT_STAT, fg=col, bg=SB2)
            lbl.pack()
            self._stat[key] = lbl

        # Progress bar
        pb_frame = tk.Frame(main, bg=BG, height=16)
        pb_frame.pack(fill="x"); pb_frame.pack_propagate(False)
        self._progress_bar = ttk.Progressbar(
            pb_frame, style="OWL.Horizontal.TProgressbar",
            orient="horizontal", mode="determinate", maximum=100, value=0)
        self._progress_bar.pack(fill="x", padx=4, pady=2)

        # Filter + search toolbar
        tb = tk.Frame(main, bg=SB2, height=30)
        tb.pack(fill="x"); tb.pack_propagate(False)
        tk.Label(tb, text="  Filter:", font=FONT_SMALL, fg=DM, bg=SB2).pack(side="left")
        for opt in ("All", "Open", "SSL", "Closed", "Timeout", "Error"):
            tk.Radiobutton(
                tb, text=opt, variable=self._filter_var, value=opt,
                font=FONT_SMALL, fg=DM, bg=SB2, selectcolor=BG,
                activebackground=SB2, activeforeground=CY,
                indicatoron=False, relief="flat", padx=6, pady=3,
                cursor="hand2",
                command=self._apply_filter
            ).pack(side="left", padx=1)
        tk.Label(tb, text="  Search:", font=FONT_SMALL, fg=DM, bg=SB2).pack(side="left", padx=(12, 0))
        self._make_entry(tb, self._search_var, width=20).pack(side="left", pady=3)
        self._btn(tb, "Go", CY, self._apply_filter).pack(side="left", padx=4, pady=3)

        # Notebook
        nb = ttk.Notebook(main)
        nb.pack(fill="both", expand=True, padx=4, pady=(4, 0))

        t1 = tk.Frame(nb, bg=BG); nb.add(t1, text="  RESULTS  ")
        self._build_tab_results(t1)

        t2 = tk.Frame(nb, bg=BG); nb.add(t2, text="  LIVE LOG  ")
        self._build_tab_log(t2)

        t3 = tk.Frame(nb, bg=BG); nb.add(t3, text="  TLS INFO  ")
        self._build_tab_tls(t3)

        t4 = tk.Frame(nb, bg=BG); nb.add(t4, text="  CVE HINTS  ")
        self._build_tab_cve(t4)

        t5 = tk.Frame(nb, bg=BG); nb.add(t5, text="  ABOUT  ")
        self._build_tab_about(t5)

    # ── TAB: RESULTS ──────────────────────────────────────────────────────
    def _build_tab_results(self, parent):
        top = tk.Frame(parent, bg=SB2, height=28); top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text=" ┌─ BANNER RESULTS",
                 font=FONT_BOLD, fg=YL, bg=SB2, padx=12).pack(side="left", pady=4)
        self._btn(top, "⊞ Expand Selected", DM,
                  self._expand_row).pack(side="right", padx=8, pady=3)

        cols = ("host", "port", "service", "status", "banner", "fingerprint", "cve")
        self._tree = ttk.Treeview(parent, columns=cols, show="headings", selectmode="extended")
        for col, hdr, w, anchor in [
            ("host",        "Host",          110, "w"),
            ("port",        "Port",           55, "center"),
            ("service",     "Service",        80, "w"),
            ("status",      "Status",         75, "center"),
            ("banner",      "Banner",        330, "w"),
            ("fingerprint", "Fingerprint",   160, "w"),
            ("cve",         "Risk",           80, "center"),
        ]:
            self._tree.heading(col, text=hdr,
                command=lambda c=col: self._sort_tree(c))
            self._tree.column(col, width=w, anchor=anchor, minwidth=40)

        vs = ttk.Scrollbar(parent, orient="vertical",   command=self._tree.yview)
        hs = ttk.Scrollbar(parent, orient="horizontal", command=self._tree.xview)
        self._tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        self._tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="left", fill="y")

        self._tree.tag_configure("open",    foreground=GR)
        self._tree.tag_configure("ssl",     foreground=MG)
        self._tree.tag_configure("timeout", foreground=OR)
        self._tree.tag_configure("closed",  foreground=DM)
        self._tree.tag_configure("error",   foreground=RD)
        self._tree.tag_configure("cve",     foreground=PINK)

        self._tree.bind("<Double-1>", lambda e: self._expand_row())
        self._tree.bind("<Control-c>", lambda e: self._copy_selection())

        # Store all rows for filter
        self._all_rows: list[dict] = []
        self._sort_asc = True
        self._sort_col = ""

    # ── TAB: LOG ──────────────────────────────────────────────────────────
    def _build_tab_log(self, parent):
        top = tk.Frame(parent, bg=SB2, height=28); top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text=" ┌─ LIVE LOG",
                 font=FONT_BOLD, fg=YL, bg=SB2, padx=12).pack(side="left", pady=4)
        self._btn(top, "Clear", OR, self._clear_log).pack(side="right", padx=8, pady=3)
        self._v_autoscroll = tk.BooleanVar(value=True)
        self._chk(top, "Auto-scroll", self._v_autoscroll).pack(side="right", padx=4)

        self._log = scrolledtext.ScrolledText(
            parent, font=FONT_S, bg=BG, fg=WH, relief="flat",
            padx=12, pady=6, state="disabled", wrap="none")
        self._log.pack(fill="both", expand=True)
        for tag, fg in [
            ("ok", GR), ("err", RD), ("warn", OR),
            ("info", CY), ("dim", DM), ("mg", MG), ("pink", PINK),
        ]:
            self._log.tag_config(tag, foreground=fg)

    # ── TAB: TLS INFO ─────────────────────────────────────────────────────
    def _build_tab_tls(self, parent):
        top = tk.Frame(parent, bg=SB2, height=28); top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text=" ┌─ TLS / SSL CERTIFICATE INFO",
                 font=FONT_BOLD, fg=YL, bg=SB2, padx=12).pack(side="left", pady=4)

        self._tls_text = scrolledtext.ScrolledText(
            parent, font=FONT_S, bg=BG, fg=WH, relief="flat",
            padx=12, pady=6, state="disabled")
        self._tls_text.pack(fill="both", expand=True)
        for tag, fg in [("key", CY), ("val", WH), ("warn", OR), ("good", GR)]:
            self._tls_text.tag_config(tag, foreground=fg)

    def _add_tls_info(self, r: dict):
        pairs = _tls_lines(r)
        if not pairs:
            return
        self._tls_text.config(state="normal")
        self._tls_text.insert("end", f"\n{'─'*60}\n", "key")
        self._tls_text.insert("end", f"  {r['host']}:{r['port']}\n", "key")
        for k, v in pairs:
            old = k in ("Protocol", "Accepts") and set(v.split(", ")) & set(OLD_PROTOCOLS)
            bad = old or (k == "Trusted" and v != "yes")
            self._tls_text.insert("end", f"  {k:<14}: ", "key")
            self._tls_text.insert("end", f"{v}{'  ⚠ outdated protocol' if old else ''}\n",
                                  "warn" if bad else "good" if k == "Trusted" else "val")
        self._tls_text.config(state="disabled")
        self._tls_text.see("end")

    # ── TAB: CVE HINTS ────────────────────────────────────────────────────
    def _build_tab_cve(self, parent):
        top = tk.Frame(parent, bg=SB2, height=28); top.pack(fill="x"); top.pack_propagate(False)
        tk.Label(top, text=" ┌─ VULNERABILITY / RISK HINTS",
                 font=FONT_BOLD, fg=YL, bg=SB2, padx=12).pack(side="left", pady=4)

        self._cve_text = scrolledtext.ScrolledText(
            parent, font=FONT_S, bg=BG, fg=WH, relief="flat",
            padx=12, pady=6, state="disabled")
        self._cve_text.pack(fill="both", expand=True)
        self._cve_text.tag_config("host", foreground=CY)
        self._cve_text.tag_config("hint", foreground=PINK)
        self._cve_text.tag_config("dim",  foreground=DM)

    def _add_cve_hints(self, host: str, port: int, hints: list[str]):
        if not hints:
            return
        self._cve_text.config(state="normal")
        for h in hints:
            self._cve_text.insert("end", f"  [{host}:{port}]  ", "host")
            self._cve_text.insert("end", f"{h}\n", "hint")
        self._cve_text.config(state="disabled")
        self._cve_text.see("end")

    # ── TAB: ABOUT ────────────────────────────────────────────────────────
    def _build_tab_about(self, parent):
        f = tk.Frame(parent, bg=BG); f.pack(expand=True)
        tk.Label(f, text=r"""
   /\___/\
  ( o   o )
  (  =^=  )
   )     (
  (_______)""",
                 font=("Consolas", 13), fg=CY, bg=BG, justify="center").pack(pady=16)
        tk.Label(f, text=TOOL_NAME,  font=FONT_BIG,  fg=CY,  bg=BG).pack()
        tk.Label(f, text="Service Banner & Version Probe",
                 font=("Consolas", 12), fg=MG, bg=BG).pack(pady=4)
        for lbl, val in [
            ("Version",   VERSION),
            ("Developer", DEV),
            ("Website",   SITE),
            ("Category",  CATEGORY),
            ("Probes",    "HTTP · SSH · SMTP · FTP · POP3 · IMAP · Redis · Elastic"),
            ("SSL/TLS",   ", ".join(str(p) for p in sorted(SSL_PORTS))),
            ("Targets",   "Single IP · Hostname · CIDR · IP Range"),
            ("Ports",     "Comma-list · Ranges (1-1024) · Presets"),
            ("Export",    "HTML · JSON · CSV · TXT · Markdown"),
            ("CVE Hints", "Pattern-based risk detection"),
        ]:
            row = tk.Frame(f, bg=BG); row.pack()
            tk.Label(row, text=f"{lbl}:",
                     font=FONT_BOLD, fg=DM, bg=BG, width=14, anchor="e").pack(side="left")
            tk.Label(row, text=val,
                     font=FONT_MONO, fg=WH, bg=BG).pack(side="left")
        tk.Label(f, text="\n  ⚠  Authorised security testing use only.",
                 font=FONT_BOLD, fg=OR, bg=BG).pack()

    # ── STATUS BAR ────────────────────────────────────────────────────────
    def _build_statusbar(self):
        bar = tk.Frame(self, bg=SB2, height=24)
        bar.pack(side="bottom", fill="x"); bar.pack_propagate(False)
        tk.Frame(self, bg=BORDER, height=1).pack(side="bottom", fill="x")
        self._dot = tk.Label(bar, text="●", font=FONT_SMALL, fg=DM, bg=SB2)
        self._dot.pack(side="left", padx=(10, 4))
        self._status_lbl = tk.Label(bar,
            text="Ready — enter target and click START",
            font=FONT_SMALL, fg=DM, bg=SB2)
        self._status_lbl.pack(side="left")
        tk.Label(bar, text=f"{TOOL_NAME}  ·  v{VERSION}  ·  {DEV}  ·  {SITE}",
                 font=FONT_SMALL, fg=DM, bg=SB2).pack(side="right", padx=10)

    # ── UI HELPERS ────────────────────────────────────────────────────────
    def _make_entry(self, parent, var, width=None) -> tk.Entry:
        kw = dict(textvariable=var, font=FONT_S, fg=WH, bg=BG,
                  insertbackground=CY, relief="flat",
                  highlightthickness=1, highlightbackground=BORDER,
                  highlightcolor=CY)
        if width:
            kw["width"] = width
        return tk.Entry(parent, **kw)

    def _btn(self, parent, text, colour, cmd) -> tk.Button:
        b = tk.Button(parent, text=text, font=FONT_BOLD,
                      fg=colour, bg=BG, activeforeground=WH,
                      activebackground=colour, relief="flat",
                      cursor="hand2", bd=0, highlightthickness=1,
                      highlightbackground=BORDER, highlightcolor=colour,
                      padx=8, pady=5, command=cmd)
        b.bind("<Enter>", lambda e: b.config(bg=colour, fg=BG))
        b.bind("<Leave>", lambda e: b.config(bg=BG,     fg=colour))
        return b

    def _chk(self, parent, text, var) -> tk.Checkbutton:
        return tk.Checkbutton(parent, text=text, variable=var,
                              font=FONT_SMALL, fg=DM, bg=SB,
                              activebackground=SB, activeforeground=WH,
                              selectcolor=BG, highlightthickness=0)

    def _set_status(self, text, col=DM):
        self._dot.config(fg=col)
        self._status_lbl.config(text=text, fg=col)

    def _log_msg(self, msg: str, col=WH):
        tag = {GR:"ok", RD:"err", OR:"warn", CY:"info",
               DM:"dim", MG:"mg", PINK:"pink"}.get(col, "ok")
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self._log.config(state="normal")
        self._log.insert("end", f"[{ts}] {msg}\n", tag)
        if self._v_autoscroll.get():
            self._log.see("end")
        self._log.config(state="disabled")

    def _clear_log(self):
        self._log.config(state="normal")
        self._log.delete("1.0", "end")
        self._log.config(state="disabled")

    def _update_stats(self):
        if not self._progress:
            return
        p = self._progress
        self._stat["scanned"].config(text=str(p.done))
        self._stat["open"].config(text=str(p.open_))
        self._stat["closed"].config(text=str(p.closed))
        self._stat["errors"].config(text=str(p.errors))
        elapsed = time.time() - self.start_time if self.start_time else 0
        self._stat["elapsed"].config(text=f"{elapsed:.1f}s")
        rate = p.done / elapsed if elapsed > 0 else 0
        self._stat["rate"].config(text=f"{rate:.1f}/s")
        self._progress_bar["value"] = p.pct

    # ── SORT ──────────────────────────────────────────────────────────────
    def _sort_tree(self, col: str):
        if self._sort_col == col:
            self._sort_asc = not self._sort_asc
        else:
            self._sort_col, self._sort_asc = col, True
        reverse = not self._sort_asc

        def _key(r):
            v = len(r.get("hints", [])) if col == "cve" else r.get(col, "")
            try: return (0, int(ipaddress.ip_address(v)) if col == "host" else int(v))
            except (ValueError, TypeError): return (1, str(v).lower())

        self._all_rows.sort(key=_key, reverse=reverse)
        self._refresh_tree()

    def _apply_filter(self):
        self._refresh_tree()

    def _row_visible(self, r: dict) -> bool:
        """Apply the hide-closed option, status filter and search text."""
        f    = self._filter_var.get().lower()
        srch = self._search_var.get().lower()
        st   = r["status"]
        if st == "closed" and self._v_open_only.get() and f != "closed":
            return False
        if f == "open"    and not st.startswith("open"):        return False
        if f == "ssl"     and st != "open-ssl":                 return False
        if f == "closed"  and st != "closed":                   return False
        if f == "timeout" and st != "timeout":                  return False
        if f == "error"   and st != "error": return False
        return srch in (
            str(r["port"]) + r["service"] + r["banner"] +
            r["fingerprint"] + r.get("host", "")
        ).lower()

    def _refresh_tree(self):
        for item in self._tree.get_children():
            self._tree.delete(item)

        for r in self._all_rows:
            if self._row_visible(r):
                self._insert_row(r)

    def _show_result(self, r: dict):
        """Store a finished result and show it when it passes the filter."""
        self.results.append(r)
        self._all_rows.append(r)
        if self._progress:
            self._progress.record(r["status"])
        if self._row_visible(r):
            self._tree.see(self._insert_row(r))
        self._update_stats()

    def _insert_row(self, r: dict) -> str:
        status = r["status"]
        hints  = r.get("hints", [])
        tag = ("cve",)     if hints else \
              ("open",)    if status == "open" else \
              ("ssl",)     if status == "open-ssl" else \
              ("timeout",) if status == "timeout" else \
              ("error",)   if "error" in status else \
              ("closed",)
        return self._tree.insert("", "end", values=(
            r.get("host", ""),
            r["port"], r["service"], status,
            r["banner"], r["fingerprint"],
            "⚠" if hints else ""), tags=tag)

    # ── EXPAND ROW DETAIL ─────────────────────────────────────────────────
    def _expand_row(self):
        sel = self._tree.selection()
        if not sel:
            return
        vals = self._tree.item(sel[0], "values")
        if not vals:
            return
        host, port = vals[0], vals[1]
        match = [r for r in self._all_rows
                 if str(r["port"]) == str(port) and r.get("host","") == host]
        if not match:
            return
        r = match[0]
        win = tk.Toplevel(self)
        win.title(f"Detail — {host}:{port}")
        win.configure(bg=BG)
        win.geometry("780x480")
        txt = scrolledtext.ScrolledText(
            win, font=FONT_S, bg=BG, fg=WH, relief="flat", padx=12, pady=8)
        txt.pack(fill="both", expand=True)
        txt.tag_config("key", foreground=CY)
        txt.tag_config("val", foreground=WH)
        txt.tag_config("warn",foreground=OR)
        txt.tag_config("good",foreground=GR)

        def line(k, v, col="val"):
            txt.insert("end", f"  {k:<18}: ", "key")
            txt.insert("end", f"{v}\n", col)

        txt.insert("end", f"\n  {'─'*58}\n", "key")
        txt.insert("end", f"  {TOOL_NAME} {VERSION}  —  Scan Detail\n", "key")
        txt.insert("end", f"  {'─'*58}\n\n", "key")
        line("Host",         r.get("host",""))
        line("Port",         r["port"])
        line("Service",      r["service"])
        line("Status",       r["status"],
             "good" if r["status"].startswith("open") else "warn")
        line("Fingerprint",  r["fingerprint"])
        line("Timestamp",    r.get("ts",""))
        txt.insert("end", "\n  Raw Banner:\n", "key")
        txt.insert("end", f"  {r['banner']}\n\n", "val")
        for k, v in _tls_lines(r):
            line(f"TLS {k}", v)
        hints = r.get("hints",[])
        if hints:
            txt.insert("end", "\n  Risk Hints:\n", "key")
            for h in hints:
                txt.insert("end", f"  {h}\n", "warn")
        txt.config(state="disabled")

    # ── COPY HELPERS ──────────────────────────────────────────────────────
    def _copy_open(self):
        lines = [f"{r.get('host','')}:{r['port']}"
                 for r in self._all_rows if r["status"].startswith("open")]
        if not lines:
            messagebox.showinfo(TOOL_NAME, "No open ports found."); return
        self.clipboard_clear(); self.clipboard_append("\n".join(lines))
        self._set_status(f"Copied {len(lines)} open port(s) to clipboard.", GR)

    def _copy_selection(self):
        sel = self._tree.selection()
        if not sel: return
        rows = ["\t".join(str(v) for v in self._tree.item(s, "values")) for s in sel]
        self.clipboard_clear(); self.clipboard_append("\n".join(rows))

    # ── QUEUE DRAIN (thread-safe UI updates) ──────────────────────────────
    def _start_queue_drain(self):
        def drain():
            try:
                # Limited batch so a fast scan cannot freeze the window
                for _ in range(500):
                    self._result_queue.get_nowait()()
            except queue.Empty:
                pass
            finally:
                self.after(80, drain)
        drain()

    def _q(self, fn, *args):
        """Schedule a UI update via queue."""
        self._result_queue.put(lambda: fn(*args))

    def _log_result(self, r: dict):
        status = r["status"]
        where  = f"[{r['host']}:{r['port']}]"
        if status == "timeout":
            self._log_msg(f"{where} timeout", OR)
        elif status == "error":
            self._log_msg(f"{where} {r['banner']}", RD)
        elif status.startswith("open"):
            is_ssl = status == "open-ssl"
            fp_str = f"  [{r['fingerprint']}]" if r["fingerprint"] else ""
            cve_str= f"  {'; '.join(r['hints'])}" if r["hints"] else ""
            self._log_msg(f"{where} {r['service']}  {'SSL  ' if is_ssl else ''}"
                          f"{r['banner'][:80]}{fp_str}{cve_str}", MG if is_ssl else GR)
            if is_ssl:
                self._add_tls_info(r)
            self._add_cve_hints(r["host"], r["port"], r["hints"])

    # ── ENGINE THREAD ─────────────────────────────────────────────────────
    def _engine(self, scanner: Scanner, targets: list[str], ports: list[int]):
        def on_result(r):
            self._q(self._log_result, r)
            self._q(self._show_result, r)

        def on_host(host, ip):
            if ip:
                self._q(self._log_msg, f"[+] Target: {host} → {ip}  ports={len(ports)}", CY)
            else:
                self._q(self._log_msg, f"[!] Cannot resolve: {host}", RD)

        unresolved = scanner.run(targets, ports, on_result, on_host)
        self._q(self._on_done, unresolved, scanner.stop)

    # ── START / STOP ──────────────────────────────────────────────────────
    def _start(self):
        if self.is_running:
            messagebox.showinfo(TOOL_NAME, "Already running — click STOP first.")
            return
        raw_host  = self._v_host.get().strip()
        raw_ports = self._v_ports.get().strip()
        if not raw_host or not raw_ports:
            messagebox.showwarning(TOOL_NAME, "Enter a target host and ports."); return

        try:
            targets = expand_targets(raw_host)
        except ValueError as e:
            messagebox.showwarning(TOOL_NAME, str(e)); return
        if not targets:
            messagebox.showwarning(TOOL_NAME, "No valid targets specified."); return
        try:
            ports = parse_ports(raw_ports, strict=True)
        except ValueError as e:
            messagebox.showwarning(TOOL_NAME, str(e)); return
        if not ports:
            messagebox.showwarning(TOOL_NAME, "No valid ports specified."); return
        try:
            timeout = float(self._v_timeout.get().strip() or DEFAULT_TIMEOUT)
        except ValueError:
            timeout = 0.0
        if not 0 < timeout <= 300:
            messagebox.showwarning(
                TOOL_NAME, "Timeout must be a number between 0 and 300 seconds, e.g. 4 or 2.5.")
            return
        try:
            delay_ms = float(self._v_delay_ms.get().strip() or 0)
        except ValueError:
            delay_ms = -1.0
        if not 0 <= delay_ms <= 5000:
            messagebox.showwarning(
                TOOL_NAME, "Connect delay must be a number from 0 to 5000 milliseconds.")
            return
        n_threads = max(1, min(MAX_THREADS, int(self._v_threads.get())))
        scanner = Scanner(ScanOptions(
            threads=n_threads, timeout=timeout, delay=delay_ms / 1000.0,
            ssl_auto=self._v_ssl_auto.get(), ssl_force=self._v_ssl_force.get(),
            tls_deep=self._v_tls_deep.get(), hints=self._v_cve.get()))
        self._save_settings()

        total = len(targets) * len(ports)
        if total > 10_000:
            if not messagebox.askyesno(
                TOOL_NAME,
                f"This scan will probe {total:,} host:port combinations.\n"
                "Large scans can take a long time. Continue?"):
                return

        # Reset state
        self.results.clear()
        self._all_rows.clear()
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._tls_text.config(state="normal"); self._tls_text.delete("1.0","end"); self._tls_text.config(state="disabled")
        self._cve_text.config(state="normal"); self._cve_text.delete("1.0","end"); self._cve_text.config(state="disabled")

        self._progress = ScanProgress(total)
        self._progress_bar["value"] = 0
        for k in self._stat:
            self._stat[k].config(text="0" if k != "elapsed" else "0.0s")

        self._scanner    = scanner
        self._target     = raw_host
        self._unresolved = []
        self.is_running  = True
        self.start_time  = time.time()
        self._btn_start.config(state="disabled")
        self._btn_stop.config(state="normal")
        self._set_status(
            f"Scanning {len(targets)} host(s)  ·  {len(ports)} port(s)  ·  "
            f"{total:,} total  ·  {self._v_threads.get()} threads", CY)
        self._log_msg(
            f"[+] Starting  ·  hosts={len(targets)}  ports={len(ports)}  "
            f"total={total:,}  threads={self._v_threads.get()}", GR)

        threading.Thread(
            target=self._engine,
            args=(scanner, targets, ports), daemon=True).start()

    def _on_done(self, unresolved: list[str], stop: threading.Event):
        self.is_running = False
        self._btn_start.config(state="normal")
        self._btn_stop.config(state="disabled")
        self._update_stats()
        elapsed = self._elapsed = time.time() - self.start_time
        self._unresolved = unresolved
        open_n  = sum(1 for r in self.results if r["status"].startswith("open"))
        cve_n   = sum(1 for r in self.results if r.get("hints"))
        word, col = ("Stopped", OR) if stop.is_set() else ("Done", GR)
        if not stop.is_set():
            self._progress_bar["value"] = 100
        missing = ""
        if unresolved:
            missing = f"  ·  {len(unresolved)} host(s) could not be resolved"
            col = OR
        self._set_status(
            f"{word}  ·  {len(self.results):,} scanned  ·  "
            f"{open_n} open  ·  {cve_n} risk hints  ·  {elapsed:.1f}s{missing}", col)
        self._log_msg(
            f"[+] {word}  ·  {open_n} open  ·  "
            f"{cve_n} risk hints  ·  {elapsed:.1f}s{missing}", col)

    def _stop(self):
        self._scanner.stop.set()
        self._set_status("Stopping…", OR)
        self._log_msg("[!] Stop requested.", OR)
        self._btn_stop.config(state="disabled")

    def _clear(self):
        if self.is_running:
            messagebox.showinfo(TOOL_NAME, "Scan is running — click STOP first.")
            return
        for box in (self._tls_text, self._cve_text):
            box.config(state="normal"); box.delete("1.0", "end"); box.config(state="disabled")
        self.results.clear()
        self._all_rows.clear()
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._progress = None
        self._progress_bar["value"] = 0
        for k in self._stat:
            self._stat[k].config(text="—")
        self._set_status("Cleared.", DM)

    # ── EXPORT ────────────────────────────────────────────────────────────
    def _check_results(self) -> bool:
        if not self.results:
            messagebox.showinfo(TOOL_NAME, "No results yet."); return False
        return True

    def _write_export(self, kind: str, fn: str, text: str):
        """Write an export file and report success or failure to the user."""
        try:
            with open(fn, "w", newline="", encoding="utf-8") as f:
                f.write(text)
        except OSError as e:
            messagebox.showerror(TOOL_NAME, f"Could not save {kind} file:\n{e}")
            self._set_status(f"{kind} export failed", RD)
            return
        self._set_status(f"{kind} → {fn}", GR)
        self._log_msg(f"[+] Exported {kind}: {fn}", GR)

    def _report(self) -> dict:
        return build_report(
            self.results, self._target,
            time.time() - self.start_time if self.is_running else self._elapsed,
            self._unresolved, stopped=self.is_running or self._scanner.stop.is_set())

    def _export(self, kind: str):
        if not self._check_results(): return
        self._save_as(kind, f"obannergrab_{_ts()}", REPORT_WRITERS[kind](self._report()))

    def _save_as(self, kind: str, name: str, text: str):
        """Ask for a file name and write the text there."""
        fn = filedialog.asksaveasfilename(
            defaultextension=f".{kind}", filetypes=[(kind.upper(), f"*.{kind}")],
            initialfile=f"{name}.{kind}")
        if fn:
            self._write_export(kind.upper(), fn, text)

    # ── COMPARE ───────────────────────────────────────────────────────────
    def _compare(self):
        """Compare the current results with a JSON report saved earlier."""
        if not self._check_results(): return
        fn = filedialog.askopenfilename(
            title="Older scan (JSON export)", filetypes=[("JSON", "*.json")])
        if not fn: return
        try:
            diff = compare_reports(load_report(fn), self._report())
        except (OSError, ValueError, KeyError) as e:
            messagebox.showerror(TOOL_NAME, f"Could not compare:\n{e}"); return
        win = tk.Toplevel(self)
        win.title(f"Comparison — {TOOL_NAME}")
        win.configure(bg=BG)
        win.geometry("900x560")
        bar = tk.Frame(win, bg=SB2); bar.pack(fill="x")
        for kind in ("html", "json", "txt"):
            self._btn(bar, f"💾 {kind.upper()}", DM,
                      lambda k=kind: self._save_as(k, f"obannergrab_compare_{_ts()}", DIFF_WRITERS[k](diff))
                      ).pack(side="left", padx=4, pady=4)
        txt = scrolledtext.ScrolledText(
            win, font=FONT_S, bg=BG, fg=WH, relief="flat", padx=12, pady=8,
            highlightthickness=0)
        txt.pack(fill="both", expand=True)
        txt.tag_config("key", foreground=CY)
        for tag, fg in (("opened", PINK), ("closed", GR), ("changed", OR), ("not_scanned", DM)):
            txt.tag_config(tag, foreground=fg)
        txt.insert("end", f"\n  Old: {diff['old']}\n  New: {diff['new']}\n", "key")
        for kind, title in DIFF_TITLES.items():
            txt.insert("end", f"\n  {title} ({len(diff[kind])})\n", "key")
            for r in diff[kind]:
                txt.insert("end", f"    {r['host']}:{r['port']}  {r['service']}  {_diff_text(kind, r)}\n", kind)
                for h in r.get("risk_hints", []):
                    txt.insert("end", f"        {h}\n", kind)
        txt.config(state="disabled")

    # ──────────────────────────────────────────────────────────────────────
    def _safe_exit(self):
        self._scanner.stop.set()
        try:
            self._save_settings()
        except Exception:
            pass
        with suppress(Exception):
            if hasattr(self, "_sidebar_canvas"):
                self._sidebar_canvas.unbind_all("<MouseWheel>")
                self._sidebar_canvas.unbind_all("<Button-4>")
                self._sidebar_canvas.unbind_all("<Button-5>")
        self.destroy()

    def _load_settings(self):
        if not os.path.exists(SETTINGS_PATH):
            return
        try:
            with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return
            if data.get("host"):
                self._v_host.set(str(data["host"]))
            if data.get("ports"):
                self._v_ports.set(str(data["ports"]))
            if "threads" in data:
                with suppress(Exception):
                    self._v_threads.set(int(data["threads"]))
            if data.get("timeout"):
                self._v_timeout.set(str(data["timeout"]))
            if "delay_ms" in data:
                self._v_delay_ms.set(str(data["delay_ms"]))
            self._v_tls_deep.set(data.get("tls_deep") is True)
        except Exception:
            pass

    def _save_settings(self):
        try:
            data = {
                "host": self._v_host.get(),
                "ports": self._v_ports.get(),
                "threads": int(self._v_threads.get()),
                "timeout": self._v_timeout.get(),
                "delay_ms": self._v_delay_ms.get(),
                "tls_deep": bool(self._v_tls_deep.get()),
            }
            with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass

    def _show_summary(self):
        if not self.results:
            messagebox.showinfo(TOOL_NAME, "No results yet."); return
        open_rows = [r for r in self.results if r["status"].startswith("open")]
        by_svc: Dict[str, int] = {}
        by_fp: Dict[str, int] = {}
        hosts = set()
        for r in open_rows:
            by_svc[r["service"]] = by_svc.get(r["service"], 0) + 1
            fp = r.get("fingerprint") or "(no fingerprint)"
            by_fp[fp] = by_fp.get(fp, 0) + 1
            hosts.add(r.get("host", ""))
        win = tk.Toplevel(self)
        win.title(f"Service Summary — {TOOL_NAME}")
        win.configure(bg=BG)
        win.geometry("640x480")
        txt = scrolledtext.ScrolledText(
            win, font=FONT_S, bg=BG, fg=WH, relief="flat", padx=12, pady=8)
        txt.pack(fill="both", expand=True)
        txt.tag_config("key", foreground=CY)
        txt.tag_config("val", foreground=WH)
        txt.tag_config("good", foreground=GR)
        txt.insert("end", f"\n  {TOOL_NAME} v{VERSION} — Service Summary\n", "key")
        txt.insert("end", f"  {'─'*50}\n", "key")
        txt.insert("end", f"  Hosts with open ports : {len(hosts)}\n", "val")
        txt.insert("end", f"  Open host:port        : {len(open_rows)}\n", "good")
        txt.insert("end", f"  Total probed          : {len(self.results)}\n\n", "val")
        txt.insert("end", "  By service:\n", "key")
        for svc, n in sorted(by_svc.items(), key=lambda x: (-x[1], x[0])):
            txt.insert("end", f"    {svc:<14} {n}\n", "val")
        txt.insert("end", "\n  Top fingerprints:\n", "key")
        for fp, n in sorted(by_fp.items(), key=lambda x: (-x[1], x[0]))[:20]:
            txt.insert("end", f"    [{n:>3}] {fp}\n", "val")
        cve_n = sum(1 for r in open_rows if r.get("hints"))
        txt.insert("end", f"\n  Open ports with risk hints: {cve_n}\n", "key")
        txt.config(state="disabled")
