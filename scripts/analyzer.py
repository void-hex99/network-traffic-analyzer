#!/usr/bin/env python3
"""Analyze an authorized PCAP/PCAPNG capture and write a privacy-conscious report."""

from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import sys

from scapy.all import ARP, DNS, IP, IPv6, TCP, UDP, rdpcap


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT = PROJECT_ROOT / "reports" / "traffic-report.txt"


def analyze_packets(packets):
    """Return protocol, source-IP, and destination-IP counters."""
    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    for packet in packets:
        if ARP in packet:
            protocols["ARP"] += 1

        if IP in packet:
            ip_layer = packet[IP]
            source_ips[ip_layer.src] += 1
            destination_ips[ip_layer.dst] += 1
        elif IPv6 in packet:
            ip_layer = packet[IPv6]
            source_ips[ip_layer.src] += 1
            destination_ips[ip_layer.dst] += 1

        if TCP in packet:
            protocols["TCP"] += 1
        elif UDP in packet:
            protocols["UDP"] += 1
        elif IP in packet or IPv6 in packet:
            protocols["Other IP"] += 1
        elif ARP not in packet:
            protocols["Other"] += 1

        # DNS is an application-layer protocol; its count can overlap TCP/UDP.
        if DNS in packet:
            protocols["DNS"] += 1

    return protocols, source_ips, destination_ips


def analyze_dns_queries(packets):
    """Count DNS query domain names."""
    dns_queries = Counter()

    for packet in packets:
        if DNS in packet:
            dns_layer = packet[DNS]

            if dns_layer.qr == 0 and dns_layer.qd is not None:
                domain = dns_layer.qd.qname

                if isinstance(domain, bytes):
                    domain = domain.decode("utf-8", errors="replace")

                dns_queries[domain.rstrip(".")] += 1

    return dns_queries


def build_report(packets, include_ips=False):
    """Create a text report. IP addresses are omitted unless explicitly requested."""
    protocols, source_ips, destination_ips = analyze_packets(packets)
    lines = [
        "===== NETWORK TRAFFIC REPORT =====",

        "",
        f"Total Packets: {len(packets)}",
        "",
        "Protocol Statistics:",
    ]

    if protocols:
        lines.extend(f"{name}: {count}" for name, count in protocols.most_common())
    else:
        lines.append("No packets found.")

    if include_ips:
        lines.extend(["", "Top Source IPs:"])
        lines.extend(
            f"{ip}: {count} packets"
            for ip, count in source_ips.most_common(5)
        )
        lines.extend(["", "Top Destination IPs:"])
        lines.extend(
            f"{ip}: {count} packets"
            for ip, count in destination_ips.most_common(5)
        )
        lines.extend([
            "",
            "Privacy warning: this report contains IP addresses. Review it before sharing.",
        ])
    else:
        lines.extend([
            "",
            "Top IP addresses: omitted by default for privacy.",
            "Use --include-ips only when you are authorized to disclose this information.",
        ])

    lines.extend([
        "",
        "Note: DNS is counted separately and may overlap with TCP or UDP.",
    ])
    return "\n".join(lines) + "\n"


def main():
    parser = ArgumentParser(
        description="Analyze an authorized PCAP/PCAPNG file with Scapy."
    )
    parser.add_argument("pcap_file", help="Path to a .pcap or .pcapng capture")
    parser.add_argument(
        "--include-ips",
        action="store_true",
        help="include top source/destination IPs in the report (may expose private data)",
    )
    args = parser.parse_args()

    capture_path = Path(args.pcap_file).expanduser()
    if not capture_path.is_file():
        parser.error(f"capture file not found: {capture_path}")

    try:
        packets = rdpcap(str(capture_path))
    except Exception as exc:
        print(f"Error: could not read capture file: {exc}", file=sys.stderr)
        return 1

    report = build_report(packets, include_ips=args.include_ips)
    print(report, end="")

    try:
        DEFAULT_REPORT.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_REPORT.write_text(report, encoding="utf-8")
    except OSError as exc:
        print(f"Error: could not save report: {exc}", file=sys.stderr)
        return 1

    print(f"\nReport saved to: {DEFAULT_REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
