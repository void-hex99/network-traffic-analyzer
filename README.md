# Network Traffic Analyzer

A Python command-line tool for inspecting authorized **PCAP/PCAPNG** captures with **Scapy**. It summarizes common protocols and writes a privacy-conscious text report for networking and Blue Team/SOC practice.

## Features
- Read PCAP and PCAPNG files
- Count ARP, TCP, UDP, DNS, other IP, and other traffic
- Count IPv4 and IPv6 addresses
- Optionally show the top five source and destination IPs
- Save a text report automatically
- Omit IP addresses by default to reduce accidental disclosure
- Include unit tests

> DNS is an application-layer protocol. Its count is separate and may overlap with TCP/UDP counts.

## Project Structure
```text
network-traffic-analyzer/
├── captures/                 # Local captures; not committed
├── reports/
│   ├── dns-analysis.md
│   ├── udp-analysis.md
│   └── traffic-report.txt
├── screenshots/
├── scripts/
│   └── analyzer.py
├── tests/
│   └── test_analyzer.py
├── .gitignore
├── requirements.txt
└── README.md
```

## Install on Kali Linux

Quick system package:
```bash
sudo apt update
sudo apt install python3-scapy
```

Or use a virtual environment:
```bash
sudo apt install python3-venv
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Usage
Save an authorized capture in the local `captures/` directory, then run from the project root:
```bash
python3 scripts/analyzer.py captures/network-traffic.pcapng
```

The report is saved to `reports/traffic-report.txt`. IP addresses are omitted by default.

To include top source/destination IP addresses in a local report, only when authorized:
```bash
python3 scripts/analyzer.py captures/network-traffic.pcapng --include-ips
```

## Run tests
```bash
python3 -m unittest discover -s tests -v
```

## Example output
The following is the report currently committed in `reports/traffic-report.txt`, from a local practice capture. DNS is counted separately and may overlap with UDP/TCP:
```text
Total Packets: 133

Protocol Statistics:
UDP: 94
DNS: 70
Other IP: 30
ARP: 9
```
Actual counts depend on the capture.

## Privacy and Safe Use
Analyze only traffic from systems and networks you own or have explicit permission to monitor. Captures can contain sensitive IP addresses, DNS queries, hostnames, and other data. Review and sanitize reports and screenshots before sharing. Raw captures are excluded from Git.

## Roadmap
- [x] PCAP/PCAPNG parsing
- [x] Protocol counters and text report
- [x] Privacy-conscious default output
- [ ] CSV/JSON export
- [ ] Detailed DNS query/response summaries

## Screenshots

### Wireshark Packet Capture

![Wireshark Capture](screenshots/screenshot/wireshark-capture.png)

## Author
**[@void-hex99](https://github.com/void-hex99)**
