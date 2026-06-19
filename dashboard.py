"""
dashboard.py — Hiển thị live dashboard trên terminal dùng thư viện Rich.

Layout:
  ┌─────────────────────────────────────────────┐
  │  Header: tên tool + thời gian chạy           │
  ├─────────────────┬───────────────────────────┤
  │  Stats tổng     │  Top talkers               │
  ├─────────────────┴───────────────────────────┤
  │  Protocol breakdown (bảng ngang)             │
  ├──────────────────────────────────────────────┤
  │  Anomaly log (cuộn, màu theo severity)       │
  └──────────────────────────────────────────────┘
"""

import time
import threading

try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.live import Live
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.columns import Columns
    from rich import box as rbox
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


SEVERITY_STYLE = {
    "low": "dim white",
    "medium": "yellow",
    "high": "bold red",
    "critical": "bold white on red",
}

KIND_ICON = {
    "flood": "🌊",
    "port_scan": "🔍",
    "icmp_flood": "📡",
    "syn_flood": "⚡",
    "dns_amp": "🔊",
    "arp_spoof": "⚠",
}


class Dashboard:
    def __init__(self, analyzer, reporter, refresh_interval: float = 1.0):
        self.analyzer = analyzer
        self.reporter = reporter
        self.refresh_interval = refresh_interval
        self._stop_event = threading.Event()
        self._start_time = time.time()

    def stop(self):
        self._stop_event.set()

    def run(self):
        if not RICH_AVAILABLE:
            self._fallback_loop()
            return

        console = Console()
        with Live(
            self._build(),
            console=console,
            refresh_per_second=int(1 / self.refresh_interval),
            screen=True,
        ) as live:
            while not self._stop_event.is_set():
                time.sleep(self.refresh_interval)
                live.update(self._build())

    # ------------------------------------------------------------------ #
    #  Build layout
    # ------------------------------------------------------------------ #

    def _build(self):
        layout = Layout()
        layout.split_column(
            Layout(self._header(), name="header", size=3),
            Layout(name="middle", size=10),
            Layout(self._protocol_table(), name="proto", size=8),
            Layout(self._anomaly_table(), name="anomalies"),
        )
        layout["middle"].split_row(
            Layout(self._stats_panel(), name="stats"),
            Layout(self._talkers_table(), name="talkers"),
        )
        return layout

    def _header(self):
        elapsed = int(time.time() - self._start_time)
        h, m, s = elapsed // 3600, (elapsed % 3600) // 60, elapsed % 60
        title = Text()
        title.append("⚡ Network Analyzer", style="bold cyan")
        title.append(f"   ⏱ {h:02d}:{m:02d}:{s:02d}", style="dim")
        return Panel(title, box=rbox.SIMPLE)

    def _stats_panel(self):
        stats = self.analyzer.get_stats()
        text = Text()
        text.append(f"📦 Tổng gói: ", style="bold")
        text.append(f"{stats['total_packets']:,}\n", style="cyan")
        text.append(f"🚨 Anomaly: ", style="bold")
        text.append(f"{stats['anomaly_count']}\n", style="red" if stats["anomaly_count"] else "green")
        text.append(f"📝 Đã ghi: ", style="bold")
        text.append(f"{self.reporter.total_recorded:,}", style="dim")
        return Panel(text, title="[bold]Thống kê[/bold]", box=rbox.ROUNDED)

    def _talkers_table(self):
        stats = self.analyzer.get_stats()
        tbl = Table(box=rbox.SIMPLE, show_header=True, header_style="bold magenta")
        tbl.add_column("IP nguồn", style="cyan", no_wrap=True)
        tbl.add_column("Gói", justify="right")
        for ip, cnt in stats["top_talkers"][:8]:
            tbl.add_row(ip or "—", f"{cnt:,}")
        return Panel(tbl, title="[bold]Top Talkers[/bold]", box=rbox.ROUNDED)

    def _protocol_table(self):
        stats = self.analyzer.get_stats()
        tbl = Table(box=rbox.SIMPLE, show_header=True, header_style="bold blue", expand=True)
        proto_data = sorted(stats["by_protocol"].items(), key=lambda x: -x[1])
        for proto, _ in proto_data:
            tbl.add_column(proto, justify="right")
        if proto_data:
            tbl.add_row(*[f"{cnt:,}" for _, cnt in proto_data])
        return Panel(tbl, title="[bold]Phân tích theo giao thức[/bold]", box=rbox.ROUNDED)

    def _anomaly_table(self):
        anomalies = self.analyzer.get_anomalies()
        tbl = Table(
            box=rbox.SIMPLE,
            show_header=True,
            header_style="bold yellow",
            expand=True,
        )
        tbl.add_column("Thời gian", style="dim", width=12)
        tbl.add_column("Loại", width=12)
        tbl.add_column("Mức độ", width=10)
        tbl.add_column("IP nguồn", width=18)
        tbl.add_column("Chi tiết")

        for a in reversed(list(anomalies)[-20:]):
            from datetime import datetime
            ts = datetime.fromtimestamp(a.timestamp).strftime("%H:%M:%S")
            style = SEVERITY_STYLE.get(a.severity, "white")
            icon = KIND_ICON.get(a.kind, "•")
            tbl.add_row(
                ts,
                f"{icon} {a.kind}",
                Text(a.severity.upper(), style=style),
                a.src_ip or "—",
                a.message,
            )

        if not anomalies:
            tbl.add_row("—", "—", Text("✓ Bình thường", style="green"), "—", "Chưa phát hiện bất thường")

        return Panel(tbl, title="[bold red]🚨 Anomaly Log[/bold red]", box=rbox.ROUNDED)

    # ------------------------------------------------------------------ #
    #  Fallback (no Rich)
    # ------------------------------------------------------------------ #

    def _fallback_loop(self):
        print("[!] Thư viện Rich chưa được cài. Hiển thị dạng text đơn giản.")
        while not self._stop_event.is_set():
            stats = self.analyzer.get_stats()
            anomalies = self.analyzer.get_anomalies()
            print(
                f"\r📦 {stats['total_packets']:,} gói  "
                f"🚨 {stats['anomaly_count']} anomaly  "
                f"Giao thức: {dict(list(stats['by_protocol'].items())[:4])}",
                end="",
                flush=True,
            )
            if anomalies:
                last = anomalies[-1]
                print(f"\n⚠  [{last.severity.upper()}] {last.message}")
            time.sleep(self.refresh_interval)
