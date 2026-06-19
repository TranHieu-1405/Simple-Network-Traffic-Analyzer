"""
capture.py — Thu thập gói tin thực từ network interface bằng Scapy.
"""

import threading
from datetime import datetime

try:
    from scapy.all import sniff, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class PacketCapture:
    """
    Wrapper quanh scapy.sniff() — chạy trong background thread,
    đẩy từng gói tin vào AnomalyAnalyzer và Reporter.
    """

    def __init__(self, iface, bpf_filter, analyzer, reporter):
        if not SCAPY_AVAILABLE:
            raise RuntimeError(
                "Scapy chưa được cài đặt.\n"
                "Chạy: pip install scapy --break-system-packages"
            )
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.analyzer = analyzer
        self.reporter = reporter
        self._stop_event = threading.Event()
        self._thread = None

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #

    def start(self):
        """Khởi chạy capture trong daemon thread."""
        self._thread = threading.Thread(
            target=self._capture_loop,
            daemon=True,
            name="PacketCapture",
        )
        self._thread.start()

    def stop(self):
        """Yêu cầu dừng capture."""
        self._stop_event.set()

    # ------------------------------------------------------------------ #
    #  Internal
    # ------------------------------------------------------------------ #

    def _capture_loop(self):
        kwargs = dict(
            prn=self._handle_packet,
            store=False,          # không lưu trong RAM
            stop_filter=lambda _: self._stop_event.is_set(),
        )
        if self.iface:
            kwargs["iface"] = self.iface
        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter

        sniff(**kwargs)

    def _handle_packet(self, pkt):
        """Callback được gọi cho mỗi gói tin raw."""
        parsed = self._parse(pkt)
        if parsed:
            self.analyzer.feed(parsed)
            self.reporter.record(parsed)

    # ------------------------------------------------------------------ #
    #  Packet parser
    # ------------------------------------------------------------------ #

    @staticmethod
    def _parse(pkt):
        """
        Trích xuất các trường quan trọng từ gói Scapy thành dict thuần.
        Trả về None nếu không nhận ra loại gói.
        """
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.l2 import ARP
        try:
            from scapy.layers.dns import DNS
        except ImportError:
            DNS = None
        try:
            from scapy.layers.http import HTTPRequest, HTTPResponse
        except ImportError:
            HTTPRequest = HTTPResponse = None

        info = {
            "timestamp": datetime.utcnow().isoformat(),
            "protocol": "UNKNOWN",
            "size": len(pkt),
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "flags": None,
            "extra": {},
        }

        # ---- IP layer ------------------------------------------------- #
        if pkt.haslayer(IP):
            ip = pkt[IP]
            info["src_ip"] = ip.src
            info["dst_ip"] = ip.dst
            info["ttl"] = ip.ttl

            # TCP
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                info["protocol"] = "TCP"
                info["src_port"] = tcp.sport
                info["dst_port"] = tcp.dport
                info["flags"] = str(tcp.flags)
                if HTTPRequest and pkt.haslayer(HTTPRequest):
                    info["protocol"] = "HTTP"
                    hr = pkt[HTTPRequest]
                    info["extra"]["method"] = hr.Method.decode(errors="replace") if hr.Method else ""
                    info["extra"]["host"] = hr.Host.decode(errors="replace") if hr.Host else ""
                    info["extra"]["path"] = hr.Path.decode(errors="replace") if hr.Path else ""
                elif HTTPResponse and pkt.haslayer(HTTPResponse):
                    info["protocol"] = "HTTP"
                    info["extra"]["status"] = pkt[HTTPResponse].Status_Code

            # UDP
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                info["protocol"] = "UDP"
                info["src_port"] = udp.sport
                info["dst_port"] = udp.dport
                if DNS and pkt.haslayer(DNS):
                    info["protocol"] = "DNS"
                    dns = pkt[DNS]
                    if dns.qd:
                        info["extra"]["query"] = dns.qd.qname.decode(errors="replace")

            # ICMP
            elif pkt.haslayer(ICMP):
                icmp = pkt[IP][ICMP]
                info["protocol"] = "ICMP"
                info["extra"]["type"] = icmp.type
                info["extra"]["code"] = icmp.code

        # ---- ARP layer ------------------------------------------------ #
        elif pkt.haslayer(ARP):
            arp = pkt[ARP]
            info["protocol"] = "ARP"
            info["src_ip"] = arp.psrc
            info["dst_ip"] = arp.pdst
            info["extra"]["op"] = "request" if arp.op == 1 else "reply"

        else:
            return None  # bỏ qua gói không nhận ra

        return info