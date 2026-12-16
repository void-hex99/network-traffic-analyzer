# Network Traffic Analyzer

A beginner-friendly Python project for analyzing authorized network packet captures (PCAP/PCAPNG) with **Scapy**. The project is designed to practice network protocol analysis and foundational Blue Team skills.

## Features

- Read packet captures in PCAP and PCAPNG formats
- Count ARP, TCP, UDP, DNS, other IP, and other non-IP traffic
- Identify the top source and destination IP addresses
- Generate a text-based traffic report
- Inspect captured traffic with Wireshark

> DNS is an application-layer protocol. A DNS packet can also use UDP or TCP, so DNS counts may overlap with transport-protocol counts.

## Technologies

- Python 3
- Scapy
- Wireshark
- Kali Linux
- Git and GitHub

## Project Structure

```text
network-traffic-analyzer/
├── captures/                 # Local packet captures (not committed)
├── reports/
│   ├── dns-analysis.md
│   ├── udp-analysis.md
│   └── traffic-report.txt
├── screenshots/              # Add project screenshots here
├── scripts/
│   └── analyzer.py
├── .gitignore
├── requirements.txt
└── README.md
```

## Requirements

- Python 3
- Scapy
- A PCAP or PCAPNG capture file that you are authorized to analyze

## Installation on Kali Linux

Install Scapy using the Kali package manager:

```bash
sudo apt update
sudo apt install python3-scapy
```

Alternatively, install the Python dependency from the project root:

```bash
python3 -m pip install -r requirements.txt
```

## Usage

1. Save an authorized Wireshark capture as a `.pcap` or `.pcapng` file in the local `captures/` directory.
2. From the project root, run:

```bash
python3 scripts/analyzer.py captures/network-traffic.pcapng
```

The script prints protocol statistics and the top source and destination IP addresses. It also saves the generated report to:

```text
reports/traffic-report.txt
```

Use the actual filename of your capture if it differs from the example.

## Example Results

The following is an example from a local test capture:

| Metric | Example count |
|---|---:|
| Total packets | 133 |
| Other | 58 |
| UDP | 54 |
| DNS | 35 |
| Other IP | 12 |
| ARP | 9 |

Counts depend on the capture file. DNS is counted separately and may overlap with UDP or TCP.

## Learning Objectives

- Understand packet captures and common network protocols
- Explore TCP, UDP, DNS, and ARP traffic
- Summarize source and destination IP activity
- Practice Python scripting and basic automation
- Build foundational Blue Team / SOC analysis skills

## Privacy and Safe Use

Use this tool only with packet captures from networks you own or have explicit permission to analyze. Packet captures can contain sensitive information. Review and sanitize them before sharing.

The `captures/` directory is excluded from Git by `.gitignore`. Do not commit raw captures, credentials, tokens, or private network data.

## Future Improvements

- More detailed DNS query and response summaries
- CSV and JSON report export
- Improved protocol classification and error handling
- Automated tests and sample sanitized data

## Author

**void-hex99**
