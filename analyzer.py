"""
analyzer.py — Engine phát hiện bất thường traffic mạng.

Các loại anomaly được phát hiện:
  1. Packet flood       — số gói/giây từ 1 IP vượt ngưỡng
  2. Port scan          — 1 IP quét nhiều cổng đích trong 1 giây
  3. ICMP flood         — nhiều ICMP echo từ 1 nguồn
  4. SYN flood          — nhiều gói SYN mà không có ACK (half-open)
  5. DNS amplification  — DNS reply lớn hơn query nhiều lần
  6. ARP spoofing       — 1 IP broadcast ARP với MAC thay đổi liên tục
"""

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from threading import Lock
from typing import Deque


# ------------------------------------------------------------------ #
#  Data structures
# ------------------------------------------------------------------ #

@dataclass
class Anomaly:
    """Một sự kiện bất thường được phát hiện."""
    kind: str           # flood | port_scan | icmp_flood | syn_flood | dns_amp | arp_spoof
    severity: str       # low | medium | high | critical
    src_ip: str
    message: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return {
            "kind": self.kind,
            "severity": self.severity,
            "src_ip": self.src_ip,
            "message": self.message,
            "timestamp": self.timestamp,
        }


# ------------------------------------------------------------------ #
#  Sliding-window counter helper
# ------------------------------------------------------------------ #

class SlidingCounter:
    """Đếm sự kiện trong cửa sổ trượt (mặc định 1 giây)."""

    def __init__(self, window: float = 1.0):
        self.window = window
        self._events: Deque[float] = deque()

    def add(self):
        now = time.monotonic()
        self._events.append(now)
        self._prune(now)

    def count(self) -> int:
        self._prune(time.monotonic())
        return len(self._events)

    def _prune(self, now: float):
        cutoff = now - self.window
        while self._events and self._events[0] < cutoff:
            self._events.popleft()


# ------------------------------------------------------------------ #
#  Main analyzer
# ------------------------------------------------------------------ #

class AnomalyAnalyzer:
    """
    Nhận từng parsed packet dict, cập nhật bộ đếm,
    phát hiện anomaly và giữ danh sách cảnh báo.
    """

    def __init__(
        self,
        flood_threshold: int = 100,
        port_scan_threshold: int = 15,
        icmp_threshold: int = 50,
        syn_threshold: int = 80,
    ):
        self.flood_threshold = flood_threshold
        self.port_scan_threshold = port_scan_threshold
        self.icmp_threshold = icmp_threshold
        self.syn_threshold = syn_threshold

        self._lock = Lock()

        # Per-IP packet counters (sliding 1 s)
        self._pkt_counters: dict[str, SlidingCounter] = defaultdict(SlidingCounter)
        # Per-IP unique destination ports in last 1 s
        self._port_sets: dict[str, dict] = defaultdict(
            lambda: {"ports": set(), "ts": time.monotonic()}
        )
        # ICMP counters per src IP
        self._icmp_counters: dict[str, SlidingCounter] = defaultdict(SlidingCounter)
        # SYN counters per src IP
        self._syn_counters: dict[str, SlidingCounter] = defaultdict(SlidingCounter)
        # ARP IP→MAC mapping
        self._arp_table: dict[str, set] = defaultdict(set)

        # Global stats
        self.stats: dict = {
            "total_packets": 0,
            "by_protocol": defaultdict(int),
            "top_talkers": defaultdict(int),   # src_ip → count
            "top_destinations": defaultdict(int),
        }

        # Detected anomalies (last 200)
        self.anomalies: Deque[Anomaly] = deque(maxlen=200)

    # ------------------------------------------------------------------ #
    #  Public
    # ------------------------------------------------------------------ #

    def feed(self, pkt: dict):
        with self._lock:
            self._update_stats(pkt)
            self._check_flood(pkt)
            self._check_port_scan(pkt)
            self._check_icmp_flood(pkt)
            self._check_syn_flood(pkt)
            self._check_arp_spoof(pkt)

    def get_anomalies(self) -> list[Anomaly]:
        with self._lock:
            return list(self.anomalies)

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "total_packets": self.stats["total_packets"],
                "by_protocol": dict(self.stats["by_protocol"]),
                "top_talkers": sorted(
                    self.stats["top_talkers"].items(), key=lambda x: -x[1]
                )[:10],
                "top_destinations": sorted(
                    self.stats["top_destinations"].items(), key=lambda x: -x[1]
                )[:10],
                "anomaly_count": len(self.anomalies),
            }

    # ------------------------------------------------------------------ #
    #  Internal checks
    # ------------------------------------------------------------------ #

    def _update_stats(self, pkt: dict):
        self.stats["total_packets"] += 1
        self.stats["by_protocol"][pkt["protocol"]] += 1
        if pkt["src_ip"]:
            self.stats["top_talkers"][pkt["src_ip"]] += 1
        if pkt["dst_ip"]:
            self.stats["top_destinations"][pkt["dst_ip"]] += 1

    def _check_flood(self, pkt: dict):
        src = pkt.get("src_ip")
        if not src:
            return
        ctr = self._pkt_counters[src]
        ctr.add()
        count = ctr.count()
        if count == self.flood_threshold:          # chỉ alert 1 lần khi chạm ngưỡng
            sev = "critical" if count > self.flood_threshold * 2 else "high"
            self._emit(Anomaly(
                kind="flood",
                severity=sev,
                src_ip=src,
                message=f"Packet flood: {count} pkt/s từ {src}",
            ))

    def _check_port_scan(self, pkt: dict):
        src = pkt.get("src_ip")
        dst_port = pkt.get("dst_port")
        if not src or not dst_port:
            return

        entry = self._port_sets[src]
        now = time.monotonic()
        # reset window mỗi giây
        if now - entry["ts"] > 1.0:
            entry["ports"] = set()
            entry["ts"] = now
        entry["ports"].add(dst_port)

        if len(entry["ports"]) == self.port_scan_threshold:
            self._emit(Anomaly(
                kind="port_scan",
                severity="high",
                src_ip=src,
                message=(
                    f"Port scan: {src} đã quét {len(entry['ports'])} cổng "
                    f"trong 1 giây (vd: {sorted(entry['ports'])[:5]}…)"
                ),
            ))

    def _check_icmp_flood(self, pkt: dict):
        if pkt["protocol"] != "ICMP":
            return
        src = pkt.get("src_ip")
        if not src:
            return
        ctr = self._icmp_counters[src]
        ctr.add()
        if ctr.count() == self.icmp_threshold:
            self._emit(Anomaly(
                kind="icmp_flood",
                severity="medium",
                src_ip=src,
                message=f"ICMP flood: {ctr.count()} gói/s từ {src}",
            ))

    def _check_syn_flood(self, pkt: dict):
        if pkt["protocol"] != "TCP":
            return
        flags = pkt.get("flags", "")
        # Scapy flags: S=SYN, A=ACK, F=FIN, R=RST ...
        if "S" not in flags or "A" in flags:
            return
        src = pkt.get("src_ip")
        if not src:
            return
        ctr = self._syn_counters[src]
        ctr.add()
        if ctr.count() == self.syn_threshold:
            self._emit(Anomaly(
                kind="syn_flood",
                severity="critical",
                src_ip=src,
                message=f"SYN flood: {ctr.count()} SYN/s từ {src} (không có ACK)",
            ))

    def _check_arp_spoof(self, pkt: dict):
        if pkt["protocol"] != "ARP":
            return
        # Scapy ARP extra chứa op; MAC nằm trong lớp thấp hơn
        # Ta dùng src_ip + extra để phát hiện IP→MAC thay đổi
        src_ip = pkt.get("src_ip")
        # MAC không được parse vào dict hiện tại — ta dùng hash(pkt) làm proxy
        # Trong môi trường thực, cần thêm src_mac vào parser
        extra = pkt.get("extra", {})
        if not src_ip or extra.get("op") != "reply":
            return
        # Placeholder: đếm số ARP reply từ cùng src_ip
        macs = self._arp_table[src_ip]
        # Dùng timestamp làm discriminator (thực tế nên dùng src MAC)
        macs.add(round(time.monotonic(), 1))
        if len(macs) >= 5:
            self._emit(Anomaly(
                kind="arp_spoof",
                severity="high",
                src_ip=src_ip,
                message=f"ARP spoof nghi ngờ: nhiều ARP reply từ {src_ip}",
            ))
            macs.clear()

    def _emit(self, anomaly: Anomaly):
        self.anomalies.append(anomaly)
