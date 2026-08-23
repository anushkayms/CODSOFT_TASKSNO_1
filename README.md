# CODSOFT_TASKSNO_1
NETWORK PACKET ANALYZER 
# Network Packet Analyzer 🔍

**Network Packet Analyzer** is a Python-based cybersecurity tool that captures live network packets and analyzes important information such as source IP, destination IP, protocol, ports, packet size, and payload details.

The project is built using **Python and Scapy** and is designed to help understand how devices communicate over a network.

## ✨ Key Features

* 📡 **Live Packet Capture:** Captures network packets in real time using Scapy.
* 🌐 **IP Analysis:** Extracts source and destination IP addresses.
* 🔄 **Protocol Detection:** Identifies TCP, UDP, ICMP, and other packet types.
* 🔢 **Port Information:** Displays source and destination ports.
* 📦 **Packet Details:** Shows packet length and a small payload snippet when available.
* 📊 **Traffic Statistics:** Displays total packets, protocol breakdown, and top source IPs.
* 💾 **CSV Logging:** Optionally saves captured packet information to a CSV file.
* 🎯 **Packet Filtering:** Supports filters such as TCP, UDP, or specific ports.
* 🖥️ **Interface Selection:** Allows packet capture from a selected network interface.

## 🛠️ Tech Stack

* **Language:** Python
* **Packet Analysis:** Scapy
* **Packet Capture Support:** Npcap
* **Data Logging:** Python CSV module
* **Environment:** Windows Command Prompt / PowerShell

## 🚀 Getting Started

### 1. Prerequisites

* Python 3.x
* Npcap installed on Windows
* Administrator privileges for packet capture

### 2. Installation

```bash
# Clone the repository
git clone <your-github-repository-url>

# Open the project folder
cd CODSOFT_TASKSNO_2

# Install dependencies
pip install -r requirements.txt
```

### 3. Run the Analyzer

Run Command Prompt or PowerShell as **Administrator** and use:

```bash
python packet_analyzer.py -c 30
```

This captures and analyzes 30 packets.

To continuously capture packets until stopped:

```bash
python packet_analyzer.py
```

Press `Ctrl + C` to stop the capture.

### 4. Useful Commands

List available network interfaces:

```bash
python packet_analyzer.py --list-interfaces
```

Capture packets from a specific interface:

```bash
python packet_analyzer.py -i "<interface-name>"
```

Save captured packet details to a CSV file:

```bash
python packet_analyzer.py -c 30 -o capture_log.csv
```

Apply a packet filter:

```bash
python packet_analyzer.py -f "tcp port 443"
```

## 📊 Sample Output

Example output from the packet analyzer:

![Packet Analyzer Sample Output](packet-analyzer-output.png)

The analyzer displays:

* Time
* Source IP
* Destination IP
* Protocol
* Source Port
* Destination Port
* Packet Length
* Payload Snippet

It also provides a summary showing total packets captured, protocol distribution, and top source IP addresses.

## 🧠 What This Project Demonstrates

This project demonstrates the basics of network traffic analysis by:

* Capturing packets from a network interface
* Inspecting packet structure
* Identifying communication endpoints
* Understanding network protocols
* Observing normal network traffic
* Organizing captured information for analysis

## 🔐 Educational & Safety Note

This project is intended for **educational and authorized network analysis only**.

Packet capture should only be performed on your own device, your own network, or networks where you have explicit permission to monitor traffic.

Modern HTTPS traffic is encrypted, so packet capture may show metadata such as IP addresses, ports, and packet information without exposing the actual contents of encrypted communications.

## 🎓 Project Context

Developed as part of the **CODSOFT Cybersecurity Internship Program – Network Packet Analyzer Task**.

---

Built with Python and Scapy to explore how network communication works. 🔍
