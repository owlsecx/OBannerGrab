from .deps import datetime, threading

# ══════════════════════════════════════════════════════════════════════════
#  PROGRESS TRACKER
# ══════════════════════════════════════════════════════════════════════════

class ScanProgress:
    def __init__(self, total: int):
        self.total     = total
        self.done      = 0
        self.open_     = 0
        self.closed    = 0
        self.errors    = 0
        self._lock     = threading.Lock()

    def record(self, status: str):
        with self._lock:
            self.done += 1
            if status.startswith("open"):
                self.open_ += 1
            elif status == "closed":
                self.closed += 1
            else:
                self.errors += 1

    @property
    def pct(self) -> float:
        return (self.done / self.total * 100) if self.total else 0


def _ts() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")
