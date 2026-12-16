
from scapy.all import rdpcap, IP, TCP, UDP, ARP, DNS
from collections import Counter
from pathlib import Path
import sys

def analyze_pcap(filename):
    packets = rdpcap(filename)

    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    for packet in packets:
        if ARP in packet:
            protocols["ARP"] += 1

        elif IP in packet:
            ip = packet[IP]
            source_ips[ip.src] += 1
            destination_ips[ip.dst] += 1

            if TCP in packet:
                protocols["TCP"] += 1
            elif UDP in packet:
                protocols["UDP"] += 1
            else:
                protocols["Other IP"] += 1

            if DNS in packet:
                protocols["DNS"] += 1

        else:
            protocols["Other"] += 1

    report = []
    report.append("===== NETWORK TRAFFIC REPORT =====")
    report.append(f"Total Packets: {len(packets)}")

    report.append("\nProtocol Statistics:")
    for protocol, count in protocols.most_common():
        report.append(f"{protocol}: {count}")

    report.append("\nTop Source IPs:")
    for ip, count in source_ips.most_common(5):
        report.append(f"{ip}: {count} packets")

    report.append("\nTop Destination IPs:")
    for ip, count in destination_ips.most_common(5):
        report.append(f"{ip}: {count} packets")

    output = "\n".join(report)

    print(output)

    report_path = Path("reports/traffic-report.txt")
    report_path.parent.mkdir(exist_ok=True)
    report_path.write_text(output + "\n")

    print(f"\nReport saved to: {report_path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 analyzer.py <pcap_file>")
    else:
        analyze_pcap(sys.argv[1])
