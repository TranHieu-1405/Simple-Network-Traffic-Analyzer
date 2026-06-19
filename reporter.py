"""
reporter.py — Ghi nhận và xuất báo cáo.

Chức năng:
  - Lưu tất cả gói đã parse vào buffer (giới hạn RAM)
  - Xuất JSON / CSV
  - Cung cấp tóm tắt cho dashboard
"""

import csv
import json
import time
from collections import deque
from pathlib import Path
from threading import Lock


class Reporter:
    MAX_BUFFER = 50_000  # giới hạn gói lưu trong RAM

    def __init__(self):
        self._buffer: deque[dict] = deque(maxlen=self.MAX_BUFFER)
        self._lock = Lock()
        self.total_recorded = 0

    # ------------------------------------------------------------------ #
    #  Ingest
    # ------------------------------------------------------------------ #

    def record(self, pkt: dict):
        with self._lock:
            self._buffer.append(pkt)
            self.total_recorded += 1

    # ------------------------------------------------------------------ #
    #  Export
    # ------------------------------------------------------------------ #

    def export_json(self, path: str):
        """Xuất toàn bộ buffer ra file JSON."""
        out = Path(path)
        with self._lock:
            data = {
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "total_captured": self.total_recorded,
                "packets_in_buffer": len(self._buffer),
                "packets": list(self._buffer),
            }
        out.write_text(json.dumps(data, indent=2, default=str))
        print(f"[+] JSON xuất: {out.resolve()}  ({len(data['packets'])} gói)")

    def export_csv(self, path: str):
        """Xuất buffer ra CSV."""
        out = Path(path)
        fields = [
            "timestamp", "protocol", "src_ip", "dst_ip",
            "src_port", "dst_port", "flags", "size",
        ]
        with self._lock:
            rows = [
                {f: pkt.get(f, "") for f in fields}
                for pkt in self._buffer
            ]
        with out.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        print(f"[+] CSV xuất: {out.resolve()}  ({len(rows)} dòng)")

    def summary(self) -> dict:
        """Trả về tóm tắt nhanh để dashboard dùng."""
        with self._lock:
            return {
                "buffered": len(self._buffer),
                "total": self.total_recorded,
            }
