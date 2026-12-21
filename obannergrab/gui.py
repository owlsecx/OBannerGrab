from .deps import Any, Dict, Optional, csv, datetime, filedialog, json, messagebox, os, platform, queue, re, scrolledtext, socket, ssl, suppress, threading, time, tk, ttk
from .constants import BG, BORDER, CATEGORY, CY, CY2, DEFAULT_PORTS, DEFAULT_TIMEOUT, DEV, DM, FONT_BIG, FONT_BOLD, FONT_MONO, FONT_S, FONT_SMALL, FONT_STAT, FONT_TITLE, GR, MAX_THREADS, MG, OR, PINK, PORT_PRESETS, RD, SB, SB2, SERVICE_MAP, SETTINGS_PATH, SITE, SSL_PORTS, TOOL_NAME, VERSION, WH, YEAR, YL
from .probe import check_cve_hints, fingerprint_banner, get_ssl_info, probe_service
from .progress import ScanProgress, _ts
from .targets import expand_targets, parse_ports

# ══════════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ══════════════════════════════════════════════════════════════════════════

class OBannerGrabApp(tk.Tk):

    def __init__(self):
        super().__init__()

        self.is_running    = False
        self.stop_event    = threading.Event()
        self.start_time    = 0.0
        self.results: list = []
        self._results_lock = threading.Lock()
        self._progress: Optional[ScanProgress] = None
        self._semaphore    = threading.Semaphore(20)
        self._result_queue: queue.Queue = queue.Queue()
        self._filter_var   = tk.StringVar(value="All")
        self._search_var   = tk.StringVar()
        self._summary: Dict[str, Any] = {}

        self.tk.call("tk", "scaling", 1.0)
        self.title(f"{TOOL_NAME}  —  Service Banner & Version Probe  ·  {SITE}")
        self.configure(bg=BG)
        self._maximize()
        self.minsize(1200, 720)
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
            troughcolor=SB2, background=CY2,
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

    # ──────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(side="left", fill="y")
        self._build_main(body)
        self._build_statusbar()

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

        self._v_cve = tk.BooleanVar(value=True)
        self._chk(ef, "Show CVE / risk hints", self._v_cve).pack(anchor="w")

        self._v_open_only = tk.BooleanVar(value=False)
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
        self._btn(xf, "💾  Export CSV",   DM, self._exp_csv ).pack(fill="x", pady=2)
        self._btn(xf, "💾  Export JSON",  DM, self._exp_json).pack(fill="x", pady=2)
        self._btn(xf, "💾  Export TXT",   DM, self._exp_txt ).pack(fill="x", pady=2)
        self._btn(xf, "💾  Export HTML",  DM, self._exp_html).pack(fill="x", pady=2)
        self._btn(xf, "📋  Service Summary", DM, self._show_summary).pack(fill="x", pady=2)

        # ── HELP ──────────────────────────────────────────────────────────
        sec("QUICK HELP")
        hf = tk.Frame(inner, bg=SB); hf.pack(fill="x", padx=14, pady=6)
        help_lines = [
            "• CIDR:  192.168.1.0/24",
            "• Range: 192.168.1.1-50",
            "• Ports: 80,443 or 1-1024",
            "• Red row = closed",
            "• Green  = open",
            "• Purple = open SSL/TLS",
            "• Orange = timeout / error",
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
        pb_frame = tk.Frame(main, bg=BG, height=10)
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
        self._tree.tag_configure("closed",  foreground=BORDER)
        self._tree.tag_configure("error",   foreground=RD)
        self._tree.tag_configure("cve",     foreground=PINK)

        self._tree.bind("<Double-1>", lambda e: self._expand_row())
        self._tree.bind("<Control-c>", lambda e: self._copy_selection())

        # Store all rows for filter
        self._all_rows: list[dict] = []
        self._sort_asc = True
        self._sort_col = "port"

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

    def _add_tls_info(self, host: str, port: int, info: dict):
        if not any(info.values()):
            return
        self._tls_text.config(state="normal")
        self._tls_text.insert("end", f"\n{'─'*60}\n", "key")
        self._tls_text.insert("end", f"  {host}:{port}\n", "key")
        for k, v in info.items():
            if v:
                self._tls_text.insert("end", f"  {k:<14}: ", "key")
                col = "warn" if ("TLSv1.0" in v or "TLSv1.1" in v) else "val"
                self._tls_text.insert("end", f"{v}\n", col)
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
        self._cve_text.insert("end", f"  [{host}:{port}]  ", "host")
        for h in hints:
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
            ("Export",    "CSV · JSON · TXT · HTML"),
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
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self, bg=SB2, height=24)
        bar.pack(fill="x"); bar.pack_propagate(False)
        self._dot = tk.Label(bar, text="●", font=FONT_SMALL, fg=DM, bg=SB2)
        self._dot.pack(side="left", padx=(10, 4))
        self._status_lbl = tk.Label(bar,
            text="Ready — enter target and click START",
            font=FONT_SMALL, fg=DM, bg=SB2)
        self._status_lbl.pack(side="left")
        tk.Label(bar, text=f"{TOOL_NAME}  ·  v{VERSION}  ·  {DEV}  ·  {SITE}",
                 font=FONT_SMALL, fg=BORDER, bg=SB2).pack(side="right", padx=10)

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
            v = r.get(col, "")
            try: return (0, int(v))
            except (ValueError, TypeError): return (1, str(v).lower())

        self._all_rows.sort(key=_key, reverse=reverse)
        self._refresh_tree()

    def _apply_filter(self):
        self._refresh_tree()

    def _refresh_tree(self):
        f   = self._filter_var.get().lower()
        srch = self._search_var.get().lower()

        for item in self._tree.get_children():
            self._tree.delete(item)

        for r in self._all_rows:
            st = r["status"]
            if f == "open"    and not st.startswith("open"):        continue
            if f == "ssl"     and st != "open-ssl":                 continue
            if f == "closed"  and st != "closed":                   continue
            if f == "timeout" and st != "timeout":                  continue
            if f == "error"   and st not in ("error", "ssl-error"): continue
            if srch and srch not in (
                str(r["port"]) + r["service"] + r["banner"] +
                r["fingerprint"] + r.get("host", "")
            ).lower():
                continue
            self._insert_row(r)

    def _insert_row(self, r: dict):
        status = r["status"]
        hints  = r.get("hints", [])
        tag = ("cve",)     if hints else \
              ("open",)    if status == "open" else \
              ("ssl",)     if status == "open-ssl" else \
              ("timeout",) if status == "timeout" else \
              ("error",)   if "error" in status else \
              ("closed",)
        self._tree.insert("end", "", values=(
            r.get("host", ""),
            r["port"], r["service"], status,
            r["banner"], r["fingerprint"],
            "⚠" if hints else ""), tags=tag)
        self._tree.see(self._tree.get_children()[-1])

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
        for tkey in ("tls_version","cipher","cn","expires"):
            if r.get(tkey):
                line(f"TLS {tkey}", r[tkey])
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
                while True:
                    fn = self._result_queue.get_nowait()
                    fn()
            except queue.Empty:
                pass
            self.after(80, drain)
        drain()

    def _q(self, fn, *args):
        """Schedule a UI update via queue."""
        self._result_queue.put(lambda: fn(*args))

    # ── GRAB ENGINE ───────────────────────────────────────────────────────
    def _grab_banner(self, ip: str, port: int, hostname: str):
        self._semaphore.acquire()
        if self.stop_event.is_set():
            self._semaphore.release()
            return

        sock = None
        result = {
            "host":        hostname,
            "port":        port,
            "service":     SERVICE_MAP.get(port, "unknown"),
            "status":      "closed",
            "banner":      "",
            "fingerprint": "",
            "hints":       [],
            "ts":          datetime.now().isoformat(),
            "tls_version": "", "cipher": "", "cn": "", "expires": "",
        }

        try:
            timeout = float(self._v_timeout.get() or DEFAULT_TIMEOUT)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))

            is_ssl = (self._v_ssl_force.get() or
                      (self._v_ssl_auto.get() and port in SSL_PORTS))
            if is_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=hostname)
                tls_info = get_ssl_info(sock)
                result.update(tls_info)

            data   = probe_service(sock, port, hostname)
            banner = data.decode(errors="ignore").strip()
            first  = banner.splitlines()[0] if banner else ""
            cleaned = re.sub(r"[^\x20-\x7E]+", " ", first).strip()

            result["status"]      = "open-ssl" if is_ssl else "open"
            result["banner"]      = cleaned[:200] if cleaned else "(no banner)"
            result["fingerprint"] = fingerprint_banner(
                banner, port)  # use full banner for matching
            if self._v_cve.get():
                result["hints"] = check_cve_hints(banner)

            col    = MG if is_ssl else GR
            fp_str = f"  [{result['fingerprint']}]" if result["fingerprint"] else ""
            cve_str= f"  {'; '.join(result['hints'])}" if result["hints"] else ""
            self._q(self._log_msg,
                    f"[{port:>5}] {result['service']:<10} "
                    f"{'SSL ' if is_ssl else '    '}"
                    f"{result['banner'][:80]}{fp_str}{cve_str}", col)
            if is_ssl and any(result[k] for k in ("tls_version","cipher","cn")):
                self._q(self._add_tls_info, hostname, port, tls_info)
            if result["hints"]:
                self._q(self._add_cve_hints, hostname, port, result["hints"])

        except ConnectionRefusedError:
            result["status"] = "closed"
        except socket.timeout:
            result["status"] = "timeout"
            self._q(self._log_msg, f"[{port:>5}] timeout", OR)
        except ssl.SSLError as e:
            result["status"] = "ssl-error"
            result["banner"] = str(e)[:100]
            self._q(self._log_msg, f"[{port:>5}] SSL error: {e}", OR)
        except OSError as e:
            result["status"] = "error"
            result["banner"] = f"{type(e).__name__}: {str(e)[:80]}"
            self._q(self._log_msg, f"[{port:>5}] {result['banner']}", RD)
        except Exception as e:
            result["status"] = "error"
            result["banner"] = f"{type(e).__name__}: {str(e)[:80]}"
            self._q(self._log_msg, f"[{port:>5}] {result['banner']}", RD)
        finally:
            if sock:
                with suppress(Exception): sock.close()
            self._semaphore.release()

        with self._results_lock:
            self.results.append(result)
            self._all_rows.append(result)
        if self._progress:
            self._progress.record(result["status"])
        # Optionally skip closed in live view
        if not (self._v_open_only.get() and result["status"] == "closed"):
            self._q(self._insert_row, result)
        self._q(self._update_stats)
        try:
            delay_ms = float(self._v_delay_ms.get() or "0")
            if delay_ms > 0:
                time.sleep(min(delay_ms, 5000) / 1000.0)
        except ValueError:
            pass

    # ── ENGINE THREAD ─────────────────────────────────────────────────────
    def _engine(self, targets: list[str], ports: list[int]):
        # Honour UI thread slider (Semaphore was previously stuck at MAX_THREADS)
        try:
            n_threads = int(self._v_threads.get())
        except Exception:
            n_threads = 20
        n_threads = max(1, min(MAX_THREADS, n_threads))
        self._semaphore = threading.Semaphore(n_threads)

        threads = []
        for host in targets:
            if self.stop_event.is_set():
                break
            try:
                ip = socket.gethostbyname(host)
            except socket.gaierror:
                self._q(self._log_msg,
                        f"[!] Cannot resolve: {host}", RD)
                continue
            self._q(self._log_msg,
                    f"[+] Target: {host} → {ip}  ports={len(ports)}", CY)
            for port in ports:
                if self.stop_event.is_set():
                    break
                t = threading.Thread(
                    target=self._grab_banner,
                    args=(ip, port, host), daemon=True)
                t.start()
                threads.append(t)
                # Avoid unbounded Thread object growth without bound: join finished
                if len(threads) > n_threads * 4:
                    alive = []
                    for th in threads:
                        th.join(timeout=0.01)
                        if th.is_alive():
                            alive.append(th)
                    threads = alive
        for t in threads:
            while t.is_alive() and not self.stop_event.is_set():
                t.join(timeout=0.5)
            if self.stop_event.is_set():
                t.join(timeout=1.0)
        self._q(self._on_done)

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
        ports   = parse_ports(raw_ports)
        if not ports:
            messagebox.showwarning(TOOL_NAME, "No valid ports specified."); return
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

        self.stop_event.clear()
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
            target=self._engine, args=(targets, ports), daemon=True).start()

    def _on_done(self):
        self.is_running = False
        self._btn_start.config(state="normal")
        self._btn_stop.config(state="disabled")
        self._update_stats()
        self._progress_bar["value"] = 100
        elapsed = time.time() - self.start_time
        open_n  = sum(1 for r in self.results if r["status"].startswith("open"))
        cve_n   = sum(1 for r in self.results if r.get("hints"))
        self._set_status(
            f"Done  ·  {len(self.results):,} scanned  ·  "
            f"{open_n} open  ·  {cve_n} risk hints  ·  {elapsed:.1f}s", GR)
        self._log_msg(
            f"[+] Scan complete  ·  {open_n} open  ·  "
            f"{cve_n} risk hints  ·  {elapsed:.1f}s", GR)

    def _stop(self):
        self.stop_event.set()
        self._set_status("Stopping…", OR)
        self._log_msg("[!] Stop requested.", OR)
        self._btn_stop.config(state="disabled")

    def _clear(self):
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

    def _exp_csv(self):
        if not self._check_results(): return
        fn = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV","*.csv")],
            initialfile=f"obannergrab_{_ts()}.csv")
        if not fn: return
        fields = ["host","port","service","status","banner","fingerprint",
                  "tls_version","cipher","cn","expires","ts"]
        with open(fn, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader(); w.writerows(self.results)
        self._set_status(f"CSV → {fn}", GR)
        self._log_msg(f"[+] Exported CSV: {fn}", GR)

    def _exp_json(self):
        if not self._check_results(): return
        fn = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON","*.json")],
            initialfile=f"obannergrab_{_ts()}.json")
        if not fn: return
        payload = {
            "tool": TOOL_NAME, "version": VERSION,
            "dev": DEV, "site": SITE,
            "exported": datetime.now().isoformat(),
            "target": self._v_host.get(),
            "results": [
                {k: v for k, v in r.items() if k != "hints"}
                | {"risk_hints": r.get("hints", [])}
                for r in self.results
            ],
        }
        with open(fn, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        self._set_status(f"JSON → {fn}", GR)
        self._log_msg(f"[+] Exported JSON: {fn}", GR)

    def _exp_txt(self):
        if not self._check_results(): return
        fn = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text","*.txt")],
            initialfile=f"obannergrab_{_ts()}.txt")
        if not fn: return
        lines = [
            f"{TOOL_NAME} {VERSION}  ·  {DEV}  ·  {SITE}",
            "=" * 70,
            f"Target  : {self._v_host.get()}",
            f"Date    : {datetime.now().isoformat()[:19]}",
            f"Scanned : {len(self.results)}  ports",
            "", "── OPEN PORTS ──────────────────────────────────────────────────",
        ]
        for r in self.results:
            if r["status"].startswith("open"):
                fp  = f"  [{r['fingerprint']}]" if r["fingerprint"] else ""
                cve = f"  {'; '.join(r['hints'])}"  if r.get("hints") else ""
                lines.append(
                    f"  {r.get('host',''):<20}  [{r['port']:>5}]  "
                    f"{r['service']:<12}  {r['status']:<10}  "
                    f"{r['banner'][:50]}{fp}{cve}")
        lines += ["", "── ALL RESULTS ─────────────────────────────────────────────────"]
        for r in self.results:
            lines.append(
                f"  {r.get('host',''):<20}  [{r['port']:>5}]  "
                f"{r['service']:<12}  {r['status']:<10}  "
                f"{r['banner'][:60]}")
        with open(fn, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        self._set_status(f"TXT → {fn}", GR)
        self._log_msg(f"[+] Exported TXT: {fn}", GR)

    def _exp_html(self):
        if not self._check_results(): return
        fn = filedialog.asksaveasfilename(
            defaultextension=".html", filetypes=[("HTML","*.html")],
            initialfile=f"obannergrab_{_ts()}.html")
        if not fn: return

        def esc(s): return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

        rows_html = ""
        for r in self.results:
            st  = r["status"]
            col = "#c678dd" if st == "open-ssl" else \
                  "#3fb950" if st.startswith("open") else \
                  "#d29922" if st == "timeout" else \
                  "#f85149" if "error" in st else "#8b949e"
            cve = " ⚠" if r.get("hints") else ""
            rows_html += (
                f"<tr>"
                f"<td>{esc(r.get('host',''))}</td>"
                f"<td>{esc(r['port'])}</td>"
                f"<td>{esc(r['service'])}</td>"
                f"<td style='color:{col}'>{esc(st)}{cve}</td>"
                f"<td>{esc(r['banner'][:120])}</td>"
                f"<td>{esc(r['fingerprint'])}</td>"
                f"<td style='color:#ff7b72'>{esc('; '.join(r.get('hints',[])))}</td>"
                f"</tr>\n"
            )
        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>{TOOL_NAME} {VERSION} — Report</title>
<style>
  body{{background:#0d1117;color:#e6edf3;font-family:Consolas,monospace;margin:24px}}
  h1{{color:#39c5cf}} h2{{color:#e3b341;border-bottom:1px solid #30363d;padding-bottom:4px}}
  table{{border-collapse:collapse;width:100%}}
  th{{background:#161b22;color:#e3b341;padding:8px 10px;text-align:left;border:1px solid #30363d}}
  td{{padding:6px 10px;border:1px solid #21262d;font-size:12px}}
  tr:hover{{background:#1c2128}}
  .meta{{color:#8b949e;font-size:12px;margin-bottom:20px}}
</style></head><body>
<h1>◉ {TOOL_NAME} <span style='font-size:14px;color:#c678dd'>{VERSION}</span></h1>
<div class="meta">
  Developer: {DEV} · Site: {SITE} · Exported: {datetime.now().isoformat()[:19]}<br>
  Target: {esc(self._v_host.get())} · Scanned: {len(self.results)} ports
</div>
<h2>Results</h2>
<table><thead><tr>
  <th>Host</th><th>Port</th><th>Service</th><th>Status</th>
  <th>Banner</th><th>Fingerprint</th><th>Risk Hints</th>
</tr></thead><tbody>
{rows_html}
</tbody></table>
<p style="color:#8b949e;font-size:11px;margin-top:24px">
  ⚠ Authorised security testing use only. {TOOL_NAME} {VERSION} · {SITE}
</p>
</body></html>"""
        with open(fn, "w", encoding="utf-8") as f:
            f.write(html)
        self._set_status(f"HTML → {fn}", GR)
        self._log_msg(f"[+] Exported HTML: {fn}", GR)

    # ──────────────────────────────────────────────────────────────────────
    def _safe_exit(self):
        self.stop_event.set()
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
