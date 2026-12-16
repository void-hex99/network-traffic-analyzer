                                                                                                                                     
# Network Traffic Analyzer
┌──(void㉿kali)-[~/network-traffic-analyzer] A Python-based network traffic analysis tool built using Scapy and Wireshark. 
└─$ nano requirements.txt
                                                                                                                                     ## Project 
                                                                                                                                     ## Overview
┌──(void㉿kali)-[~/network-traffic-analyzer] This project analyzes captured network packets from PCAP and PCAPNG files. └─$ 
nano .gitignore It generates statistics about network protocols, source IP addresses, destination IP addresses, and DNS 
traffic.

## Features

- PCAP/PCAPNG file analysis
- TCP and UDP packet counting
- DNS traffic identification
- ARP packet detection
- Top source IP addresses
- Top destination IP addresses
- Automatic text report generation

## Technologies Used

- Python
- Scapy
- Wireshark
- Kali Linux
- Git and GitHub

## Project Structure

network-traffic-analyzer/
├── captures/
├── reports/
├── screenshots/
├── scripts/
├── README.md
└── requirements.txt

## Installation

Install Scapy:

sudo apt install python3-scapy

## Usage

Run the analyzer:

python3 scripts/analyzer.py captures/network-traffic.pcapng

## Output

The analyzer generates:

reports/traffic-report.txt

## Protocol Analysis

The tool identifies:

- TCP
- UDP
- DNS
- ARP
- Other IP traffic
- Other non-IP traffic

Note: DNS is counted separately as an
application protocol and may overlap with
TCP or UDP packet counts.

## Learning Objectives

- Understand network protocols
- Analyze network traffic
- Understand packet structures
- Practice Python automation
- Develop foundational Blue Team skills

## Disclaimer

This project is intended for educational
purposes and analysis of authorized
network captures only.

## Author

void-hex99
