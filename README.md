# ⚡ Network Protocol Analyzer

Công cụ CLI phân tích traffic mạng thời gian thực và phát hiện bất thường.

## Cài đặt

```bash
pip install -r requirements.txt
```

> **Lưu ý:** Cần Python >= 3.10 và quyền root để sniff traffic.

## Cấu trúc dự án

```
net_analyzer/
├── main.py        — Entry point, xử lý CLI arguments
├── capture.py     — Thu thập gói tin bằng Scapy
├── analyzer.py    — Engine phát hiện anomaly
├── dashboard.py   — Live terminal UI (Rich)
└── reporter.py    — Ghi log và xuất báo cáo
```

## Sử dụng

### Cơ bản
```bash
sudo python3 main.py --iface eth0
```

### Với BPF filter
```bash
sudo python3 main.py --iface eth0 --filter "tcp port 80 or port 443"
```

### Tùy chỉnh ngưỡng cảnh báo
```bash
sudo python3 main.py \
  --iface wlan0 \
  --threshold 200 \
  --port-scan-threshold 20 \
  --interval 0.5
```

### Lưu báo cáo JSON khi thoát
```bash
sudo python3 main.py --iface eth0 --output report.json
```

## Các loại anomaly được phát hiện

| Loại | Mô tả | Mức độ |
|------|-------|--------|
| `flood` | Một IP gửi quá nhiều gói/giây | HIGH / CRITICAL |
| `port_scan` | Một IP quét nhiều cổng trong 1 giây | HIGH |
| `icmp_flood` | Quá nhiều ICMP echo từ 1 nguồn | MEDIUM |
| `syn_flood` | SYN packets không kèm ACK (half-open) | CRITICAL |
| `arp_spoof` | Nhiều ARP reply từ cùng 1 IP | HIGH |

## Dashboard

```
┌──────────────────────────────────────────┐
│ ⚡ Network Analyzer   ⏱ 00:02:41        │
├──────────────┬───────────────────────────┤
│ Thống kê     │ Top Talkers               │
├──────────────┴───────────────────────────┤
│ Phân tích theo giao thức                 │
├──────────────────────────────────────────┤
│ 🚨 Anomaly Log (20 gần nhất)            │
└──────────────────────────────────────────┘
```

## Xuất báo cáo thủ công

Từ code Python:
```python
from reporter import Reporter
r = Reporter()
r.export_json("output.json")
r.export_csv("output.csv")
```

## Tìm tên interface

```bash
ip link show          # Linux
ifconfig              # macOS / Linux
```
