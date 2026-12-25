
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from scapy.all import Ether, IP, IPv6, TCP, UDP, DNS, DNSQR, ARP

from analyzer import analyze_packets, analyze_dns_queries, build_report


class AnalyzerTests(unittest.TestCase):

    def test_protocol_and_dns_counts(self):
        packets = [
            Ether() / IP(src="192.0.2.10", dst="198.51.100.20")
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.org")),

            Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(),
            Ether() / ARP(),
            Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(),
        ]

        protocols, sources, destinations = analyze_packets(packets)

        self.assertEqual(protocols["UDP"], 1)
        self.assertEqual(protocols["TCP"], 2)
        self.assertEqual(protocols["DNS"], 1)
        self.assertEqual(protocols["ARP"], 1)
        self.assertEqual(sources["192.0.2.10"], 2)
        self.assertEqual(sources["2001:db8::1"], 1)
        self.assertEqual(destinations["198.51.100.20"], 2)

    def test_ips_hidden_by_default(self):
        packet = Ether() / IP(
            src="192.0.2.1", dst="198.51.100.1"
        ) / UDP()

        report = build_report([packet])

        self.assertNotIn("192.0.2.1", report)
        self.assertIn("omitted by default", report)

    def test_ips_only_when_requested(self):
        packet = Ether() / IP(
            src="192.0.2.1", dst="198.51.100.1"
        ) / UDP()

        report = build_report([packet], include_ips=True)

        self.assertIn("192.0.2.1", report)
        self.assertIn("198.51.100.1", report)

    def test_empty_capture(self):
        report = build_report([])

        self.assertIn("Total Packets: 0", report)
        self.assertIn("No packets found.", report)

    def test_dns_query_analysis(self):
        packets = [
            Ether() / IP() / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com")),

            Ether() / IP() / UDP(sport=53001, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com")),
        ]

        queries = analyze_dns_queries(packets)

        self.assertEqual(queries["example.com"], 2)


if __name__ == "__main__":
    unittest.main()
