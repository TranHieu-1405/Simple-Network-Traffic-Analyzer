# ⚡ Network Traffic Analyzer

A real-time CLI tool for capturing live network traffic and detecting anomalies — built with Python, Scapy, and Rich.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

> ⚠️ **Disclaimer:** This tool is intended for educational purposes and for monitoring networks/systems you own or have explicit permission to test. Do not use it to capture traffic on networks you don't control.

---

## Overview

This project sniffs live packets straight off a network interface, parses them into structured data, and runs them through a lightweight anomaly-detection engine — all rendered in a live terminal dashboard. It started as a learning exercise in networking fundamentals (sockets, protocols, sliding-window counters) and ended up being a genuinely useful tool for spotting suspicious traffic patterns during security testing.

## Features

- **Live packet capture** via Scapy — no need for Wireshark to see what's happening on the wire
- **Protocol-aware parsing** — TCP, UDP, HTTP, DNS, ICMP, ARP
- **Real-time anomaly detection** using sliding-window counters (not just raw totals)
- **Terminal dashboard** powered by Rich — stats, top talkers, protocol breakdown, anomaly log
- **JSON / CSV export** for post-analysis or reporting
- **Configurable thresholds** for every detection rule

## Anomalies Detected

| Type | Description | Default Severity |
|------|-------------|-------------------|
| `flood` | A single IP sending an abnormal number of packets/sec | HIGH / CRITICAL |
| `port_scan` | A single IP probing many destination ports within 1 second | HIGH |
| `icmp_flood` | Excessive ICMP echo requests from one source (ping flood) | MEDIUM |
| `syn_flood` | TCP SYN packets without matching ACKs (half-open connections) | CRITICAL |
| `arp_spoof` | Repeated ARP replies from the same IP (possible spoofing) | HIGH |

## Architecture

```
main.py        → entry point, CLI argument parsing
capture.py     → packet sniffing & parsing (Scapy)
analyzer.py    → anomaly detection engine (sliding-window counters)
dashboard.py   → live terminal UI (Rich)
reporter.py    → buffering, JSON/CSV export
```

Each module has a single responsibility and communicates through plain Python dicts — swap out the capture backend or the UI layer without touching the detection logic.

## Installation

```bash
git clone https://github.com/<your-username>/network-traffic-analyzer.git
cd network-traffic-analyzer
pip install -r requirements.txt
```

> Requires Python 3.9+ and root/administrator privileges to capture raw packets.

**Windows users:** install [Npcap](https://npcap.com/#download) first — Scapy needs it to access the network layer.

## Usage

### Basic capture

```bash
sudo python3 main.py --iface eth0
```

### With a BPF filter

```bash
sudo python3 main.py --iface eth0 --filter "tcp port 80 or port 443"
```

### Custom detection thresholds

```bash
sudo python3 main.py \
  --iface wlan0 \
  --threshold 200 \
  --port-scan-threshold 20 \
  --interval 0.5
```

### Export a report on exit

```bash
sudo python3 main.py --iface eth0 --output report.json
```

### Finding your interface name

```bash
ip link show          # Linux
ifconfig               # macOS / Linux
ipconfig                # Windows
```

## Programmatic Export

```python
from reporter import Reporter

r = Reporter()
r.export_json("output.json")
r.export_csv("output.csv")
```

## Roadmap / Known Limitations

- No HTTPS/TLS decryption — encrypted traffic is only visible at the TCP layer
- `arp_spoof` detection can false-positive on routers that legitimately broadcast ARP frequently; tune thresholds or add a trusted-IP allowlist for your environment
- Anomalies are kept in memory only — add persistent storage (e.g. SQLite) if you need history across runs
- No outbound alerting yet (email/Slack/webhook) for critical events

## Contributing

Issues and pull requests are welcome. This started as a learning project, so feedback on detection accuracy or architecture is especially appreciated.

## License

MIT — see [LICENSE](LICENSE) for details.
