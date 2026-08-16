#!/usr/bin/env python3
"""
Network Packet Analyzer
------------------------
Captures live network packets, extracts key details (source/destination IP,
protocol, ports, size, payload snippet), and displays them in an organized
table. Optionally logs everything to a CSV file and prints summary stats
when you stop capture (Ctrl+C).

Requirements:
    pip install scapy

Usage (must run with admin/root privileges to capture packets):
    sudo python3 packet_analyzer.py
    sudo python3 packet_analyzer.py -i eth0 -c 50
    sudo python3 packet_analyzer.py -f "tcp port 80"
    sudo python3 packet_analyzer.py -o capture_log.csv
"""

import argparse
import csv
import datetime
import sys
from collections import Counter

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list


stats = {
    "total": 0,
    "protocols": Counter(),
    "top_talkers": Counter(),
}
csv_writer = None
csv_file = None


def get_protocol_name(pkt):
    if pkt.haslayer(TCP):
        return "TCP"
    elif pkt.haslayer(UDP):
        return "UDP"
    elif pkt.haslayer(ICMP):
        return "ICMP"
    else:
        return "OTHER"


def extract_packet_info(pkt):
    info = {
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "src_ip": "-",
        "dst_ip": "-",
        "protocol": "-",
        "src_port": "-",
        "dst_port": "-",
        "length": len(pkt),
        "payload_snippet": "-",
    }

    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        info["src_ip"] = ip_layer.src
        info["dst_ip"] = ip_layer.dst
        info["protocol"] = get_protocol_name(pkt)

        if pkt.haslayer(TCP):
            info["src_port"] = pkt[TCP].sport
            info["dst_port"] = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            info["src_port"] = pkt[UDP].sport
            info["dst_port"] = pkt[UDP].dport

        if pkt.haslayer(Raw):
            raw_bytes = bytes(pkt[Raw].load)
            snippet = raw_bytes[:32]
            printable = "".join(
                chr(b) if 32 <= b <= 126 else "." for b in snippet
            )
            info["payload_snippet"] = printable

    return info


def print_packet_row(info):
    print(
        f"{info['time']:<10} "
        f"{info['src_ip']:<17} "
        f"{info['dst_ip']:<17} "
        f"{info['protocol']:<6} "
        f"{str(info['src_port']):<7} "
        f"{str(info['dst_port']):<7} "
        f"{info['length']:<6} "
        f"{info['payload_snippet']}"
    )


def print_header():
    header = (
        f"{'TIME':<10} {'SOURCE IP':<17} {'DEST IP':<17} {'PROTO':<6} "
        f"{'SPORT':<7} {'DPORT':<7} {'LEN':<6} PAYLOAD (snippet)"
    )
    print(header)
    print("-" * len(header))


def process_packet(pkt):
    info = extract_packet_info(pkt)

    if info["src_ip"] == "-":
        return

    stats["total"] += 1
    stats["protocols"][info["protocol"]] += 1
    stats["top_talkers"][info["src_ip"]] += 1

    print_packet_row(info)

    if csv_writer:
        csv_writer.writerow(info)


def print_summary():
    print("\n" + "=" * 50)
    print("CAPTURE SUMMARY")
    print("=" * 50)
    print(f"Total packets captured: {stats['total']}")

    if stats["protocols"]:
        print("\nProtocol breakdown:")
        for proto, count in stats["protocols"].most_common():
            pct = (count / stats["total"]) * 100
            print(f"  {proto:<6} {count:>5}  ({pct:.1f}%)")

    if stats["top_talkers"]:
        print("\nTop source IPs:")
        for ip, count in stats["top_talkers"].most_common(5):
            print(f"  {ip:<17} {count} packets")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(description="Simple Python packet analyzer using Scapy")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (default: scapy's default)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite, stop with Ctrl+C)")
    parser.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp port 80' or 'icmp'")
    parser.add_argument("-o", "--output", help="Optional CSV file to log captured packet details")
    parser.add_argument("--list-interfaces", action="store_true", help="List available network interfaces and exit")
    args = parser.parse_args()

    if args.list_interfaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(f"  {iface}")
        sys.exit(0)

    global csv_writer, csv_file
    if args.output:
        csv_file = open(args.output, "w", newline="")
        fieldnames = ["time", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "length", "payload_snippet"]
        csv_writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        csv_writer.writeheader()
        print(f"Logging packet details to {args.output}")

    print("Starting packet capture... (Ctrl+C to stop)\n")
    print_header()

    try:
        sniff(
            iface=args.interface if args.interface else None,
            filter=args.filter if args.filter else None,
            prn=process_packet,
            count=args.count if args.count > 0 else 0,
            store=False,
        )
    except PermissionError:
        print("\nError: capturing packets requires admin/root privileges.")
        print("Try running again with 'sudo' (Linux/Mac) or as Administrator (Windows).")
        sys.exit(1)
    except KeyboardInterrupt:
        pass
    finally:
        print_summary()
        if csv_file:
            csv_file.close()
            print(f"\nSaved detailed log to {args.output}")


if __name__ == "__main__":
    main()