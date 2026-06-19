#!/usr/bin/env python3
"""
Network Protocol Analyzer — CLI entry point.
Usage:
    sudo python3 main.py --iface eth0
    sudo python3 main.py --iface eth0 --filter "tcp port 80" --output report.json
"""

import argparse
import sys
import signal

from capture import PacketCapture
from analyzer import AnomalyAnalyzer
from dashboard import Dashboard
from reporter import Reporter


def parse_args():
    parser = argparse.ArgumentParser(
        description="Network Protocol Analyzer — phát hiện bất thường traffic mạng",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "--iface", "-i",
        default=None,
        help="Network interface để sniff (vd: eth0, wlan0). Mặc định: auto-detect.",
    )
    parser.add_argument(
        "--filter", "-f",
        default="",
        help="BPF filter (vd: 'tcp port 80', 'udp'). Mặc định: tất cả gói tin.",
    )
    parser.add_argument(
        "--output", "-o",
        default=None,
        help="File JSON để lưu báo cáo khi thoát (vd: report.json).",
    )
    parser.add_argument(
        "--threshold", "-t",
        type=int,
        default=100,
        help="Ngưỡng gói/giây để cảnh báo flood (mặc định: 100).",
    )
    parser.add_argument(
        "--port-scan-threshold",
        type=int,
        default=15,
        help="Số cổng/giây từ 1 IP để coi là port scan (mặc định: 15).",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Chu kỳ refresh dashboard (giây, mặc định: 1.0).",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    analyzer = AnomalyAnalyzer(
        flood_threshold=args.threshold,
        port_scan_threshold=args.port_scan_threshold,
    )
    reporter = Reporter()
    dashboard = Dashboard(analyzer, reporter, refresh_interval=args.interval)
    capture = PacketCapture(
        iface=args.iface,
        bpf_filter=args.filter,
        analyzer=analyzer,
        reporter=reporter,
    )

    def _shutdown(sig, frame):
        print("\n[*] Đang dừng...")
        capture.stop()
        dashboard.stop()
        if args.output:
            reporter.export_json(args.output)
            print(f"[+] Báo cáo đã lưu: {args.output}")
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(f"[*] Bắt đầu capture trên interface: {args.iface or 'auto'}")
    print(f"[*] BPF filter: '{args.filter or 'none'}'")
    print("[*] Nhấn Ctrl+C để dừng.\n")

    # Start capture in background thread, dashboard in foreground
    capture.start()
    dashboard.run()  # blocking — live Rich UI


if __name__ == "__main__":
    main()
