from .deps import dataclass, datetime, queue, re, socket, suppress, threading
from .constants import DEFAULT_TIMEOUT, SERVICE_MAP, SSL_PORTS
from .probe import check_cve_hints, decode_banner, fingerprint_banner, probe_service
from .tls import deep_tls_check, get_ssl_info, tls_context, tls_hints

# ══════════════════════════════════════════════════════════════════════════
#  SCAN ENGINE  (shared by the window and the command line)
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class ScanOptions:
    threads:   int   = 20
    timeout:   float = DEFAULT_TIMEOUT
    delay:     float = 0.0     # seconds before each connection
    ssl_auto:  bool  = True    # TLS on the ports that normally use it
    ssl_force: bool  = False   # try TLS on every port
    tls_deep:  bool  = False   # trust and protocol checks (extra connections)
    hints:     bool  = True


class Scanner:
    """Probes every host:port and hands each result to a callback."""

    def __init__(self, options: ScanOptions):
        self.options = options
        self.stop    = threading.Event()

    def _connect(self, ip: str, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.options.timeout)
            sock.connect((ip, port))
        except BaseException:
            sock.close()
            raise
        return sock

    def probe_port(self, ip: str, port: int, hostname: str) -> dict:
        """Probe one port. Anything after a successful connect counts as open."""
        opt = self.options
        result = {
            "host":        hostname,
            "port":        port,
            "service":     SERVICE_MAP.get(port, "unknown"),
            "status":      "closed",
            "banner":      "",
            "fingerprint": "",
            "hints":       [],
            "ts":          datetime.now().isoformat(),
            "tls_version": "", "cipher": "", "cn": "", "expires": "", "tls": {},
        }
        sock = None
        try:
            sock = self._connect(ip, port)
            result["status"] = "open"
            if opt.ssl_force or (opt.ssl_auto and port in SSL_PORTS):
                try:
                    sock = tls_context().wrap_socket(sock, server_hostname=hostname)
                    result["status"] = "open-ssl"
                    result.update(get_ssl_info(sock))
                except (OSError, ValueError):
                    # Open port without usable TLS: read it as plain text
                    sock.close()
                    sock = self._connect(ip, port)
            banner = decode_banner(probe_service(sock, port, hostname))
            lines  = (re.sub(r"[^\x20-\x7E]+", " ", ln).strip()
                      for ln in banner.splitlines())
            result["banner"]      = next((ln for ln in lines if ln), "")[:200]
            result["fingerprint"] = fingerprint_banner(banner, port)
            if opt.hints:
                result["hints"] = check_cve_hints(banner)
        except OSError as e:
            if result["status"].startswith("open"):
                pass
            elif isinstance(e, ConnectionRefusedError):
                result["status"] = "closed"
            elif isinstance(e, socket.timeout):
                result["status"] = "timeout"
            else:
                result["status"] = "error"
                result["banner"] = f"{type(e).__name__}: {str(e)[:80]}"
        finally:
            if sock:
                with suppress(OSError): sock.close()
        if result["status"] == "open-ssl":
            if opt.tls_deep:
                result["tls"] |= deep_tls_check(lambda: self._connect(ip, port), hostname)
            if opt.hints:
                result["hints"] += tls_hints(result)
        if result["status"].startswith("open") and not result["banner"]:
            result["banner"] = "(no banner)"
        return result

    def run(self, targets: list[str], ports: list[int], on_result,
            on_host=lambda host, ip: None) -> list[str]:
        """Scan everything; returns the hosts that could not be resolved.

        on_host(host, ip) announces a host, with ip None when it has no address.
        Both callbacks run in worker threads.
        """
        todo: queue.Queue = queue.Queue(maxsize=self.options.threads * 4)
        unresolved = []

        def worker():
            while True:
                job = todo.get()
                if job is None:
                    return
                if self.options.delay > 0:
                    self.stop.wait(self.options.delay)
                if self.stop.is_set():
                    continue
                result = self.probe_port(*job)
                # A stopped scan must not add late rows to the next one
                if not self.stop.is_set():
                    on_result(result)

        def put(job):
            while True:
                with suppress(queue.Full):
                    todo.put(job, timeout=0.1)
                    return
                if self.stop.is_set():
                    return

        workers = [threading.Thread(target=worker, daemon=True)
                   for _ in range(self.options.threads)]
        for w in workers:
            w.start()
        for host in targets:
            if self.stop.is_set():
                break
            try:
                ip = socket.gethostbyname(host)
            except (OSError, UnicodeError):
                unresolved.append(host)
                on_host(host, None)
                continue
            on_host(host, ip)
            for port in ports:
                if self.stop.is_set():
                    break
                put((ip, port, host))
        if self.stop.is_set():
            # Workers are busy at most until their timeout; do not wait for them
            with suppress(queue.Empty):
                while True:
                    todo.get_nowait()
        for _ in workers:
            put(None)
        for w in workers:
            while w.is_alive() and not self.stop.is_set():
                w.join(timeout=0.1)
        return unresolved
