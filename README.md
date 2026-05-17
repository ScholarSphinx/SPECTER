# SPECTER

### *Sniffs Packets, Examines Connections, Tracks Every Route*

> Your network is talking. SPECTER listens.

SPECTER is an advanced Wi-Fi network packet sniffer built with [Scapy](https://scapy.net/). It monitors your local network in real time — intercepting traffic, identifying protocols, surfacing DNS queries and HTTP hosts, building an ARP device map, and loudly flagging anything transmitted insecurely.

\---

>  \*\*Legal Notice\*\*
> Only run SPECTER on networks you own or have explicit written permission to monitor. Unauthorized interception of network communications is illegal under the Cybercrimes Act, 2020 (South Africa), the Computer Fraud and Abuse Act (United States), the Computer Misuse Act (United Kingdom), and equivalent cybersecurity and privacy laws worldwide. This tool is intended strictly for educational use, security auditing of your own infrastructure, and authorized penetration testing.

\---

## Features

* **Protocol detection** — HTTP, HTTPS, DNS, FTP, Telnet, SSH, SMTP, ARP, ICMP, TCP, UDP
* **Insecure traffic flagging** — highlights unencrypted protocols and dangerous ports
* **Credential sniffing detection** — warns when keywords like `password=` or `Authorization:` appear in plaintext payloads
* **DNS query logging** — captures every domain name lookup on the network
* **HTTP host extraction** — logs every unencrypted web request with method, host, and path
* **ARP device table** — builds a live map of IP → MAC address from ARP traffic
* **Live stats dashboard** — periodic summary of top talkers, destinations, and protocol breakdown
* **CSV session log** — every packet written to a timestamped `.csv` for offline analysis
* **BPF filter support** — pass standard tcpdump-style filters to narrow capture scope
* **Reverse DNS resolution** — optional hostname lookup for IPs

\---

## Requirements

* Python 3.10+
* Root / Administrator privileges (raw sockets require elevated access)

### Install dependencies

```bash
pip install scapy colorama
```

On Linux you may also need:

```bash
sudo apt install libpcap-dev
```

On macOS, `libpcap` ships with Xcode Command Line Tools:

```bash
xcode-select --install
```

On Windows, install [Npcap](https://npcap.com/) (WinPcap replacement) before running.

\---

## Usage

```bash
sudo python specter.py \[OPTIONS]
```

> \*\*Always run with `sudo` (Linux/macOS) or as Administrator (Windows).\*\* Raw packet capture requires kernel-level access.

### Options

|Flag|Default|Description|
|-|-|-|
|`-i`, `--interface`|auto|Network interface to sniff on|
|`-f`, `--filter`|none|BPF filter (e.g. `tcp port 80`)|
|`-c`, `--count`|0 (unlimited)|Stop after N packets|
|`-o`, `--output`|`specter\_<timestamp>.csv`|CSV log output path|
|`--flagged-only`|off|Only display insecure packets|
|`--resolve`|off|Reverse-DNS resolve IPs (adds latency)|
|`--stats-interval`|60s|Print live stats every N seconds (0 = off)|
|`--list-interfaces`|—|Print available interfaces and exit|

### Examples

```bash
# Capture all traffic on the default interface
sudo python specter.py

# Capture on a specific interface
sudo python specter.py -i eth0
sudo python specter.py -i wlan0

# Only show unencrypted / insecure traffic
sudo python specter.py --flagged-only

# Capture only HTTP traffic with BPF filter
sudo python specter.py --filter "tcp port 80"

# Capture DNS queries only
sudo python specter.py --filter "udp port 53"

# List interfaces, then pick one
sudo python specter.py --list-interfaces
sudo python specter.py -i en0

# Capture 500 packets then stop, with hostname resolution
sudo python specter.py -c 500 --resolve

# Print live stats every 30 seconds
sudo python specter.py --stats-interval 30
```

\---

## Output

### Terminal

Each captured packet is printed inline:

```
14:03:22.841  HTTP     192.168.1.42:54312   →  93.184.216.34:80/HTTP   1240B  \[!] Unencrypted HTTP traffic
14:03:22.903  DNS      192.168.1.42:52001   →  8.8.8.8:53/DNS            72B  query=example.com
14:03:23.011  HTTPS    192.168.1.42:54400   →  142.250.80.46:443        512B
14:03:23.204  ARP      192.168.1.1 (aa:bb:cc:dd:ee:ff)  WHO-HAS  192.168.1.99
14:03:25.100  TCP      192.168.1.42:23/Telnet  →  10.0.0.5:54000        88B  \[!] Telnet (plaintext session)
```

A live stats summary prints every 60 seconds (configurable):

```
──────────────────────────────────────────────────────────────────────
  S.P.E.C.T.E.R.  ── LIVE STATS  │  uptime 00:05:42
──────────────────────────────────────────────────────────────────────
  Packets captured : 1,204
  Insecure flagged : 37  (3.1%)

  Protocol breakdown:
    HTTPS      ████████████████████████████████ 812
    DNS        ████████ 201
    HTTP       ████ 103  ← insecure
    TCP        ██ 56
    ARP        █ 22
    UDP        █ 10

  Top talkers (src):
    192.168.1.42     980 pkts
    192.168.1.1      100 pkts

  Recent DNS queries:
    fonts.googleapis.com
    cdn.jsdelivr.net
    api.example.com

  Recent HTTP hosts (unencrypted!):
    http://legacy-app.local

  ARP device table:
    192.168.1.1    aa:bb:cc:11:22:33
    192.168.1.42   dd:ee:ff:44:55:66
```

### CSV Log

Every packet is also appended to a CSV file:

```csv
timestamp,protocol,src\_ip,src\_port,dst\_ip,dst\_port,length,flagged,flag\_reason,info
14:03:22.841,HTTP,192.168.1.42,54312,93.184.216.34,80,1240,True,Unencrypted HTTP traffic,GET http://example.com/
14:03:22.903,DNS,192.168.1.42,52001,8.8.8.8,53,72,False,,query=example.com
```

Open in Excel, pandas, or any data tool for post-session analysis.

\---

## Insecure Protocol Detection

SPECTER flags the following as insecure:

|Port|Protocol|Risk|
|-|-|-|
|21|FTP|Credentials transmitted in plaintext|
|23|Telnet|Entire session is plaintext|
|25|SMTP|Unencrypted mail submission|
|80|HTTP|All web traffic unencrypted|
|110|POP3|Plaintext email retrieval|
|143|IMAP|Plaintext mailbox access|
|161|SNMP v1/v2|Community strings readable|
|512|rexec|Remote execution, plaintext|
|513|rlogin|Plaintext remote login|
|8080|HTTP Alt|Typically unencrypted|

Additionally, SPECTER inspects raw TCP payloads for keywords like `password=`, `Authorization:`, `user=`, and `login` — and escalates the warning if found.

\---

## Architecture

```
specter.py
│
├── parse\_args()          CLI argument handling
├── print\_banner()        Startup display
│
├── handle\_packet()       Main packet processor (called per packet)
│   ├── detect\_protocol() Layer inspection → protocol name
│   ├── is\_insecure()     Port + payload analysis → flag decision
│   ├── resolve\_host()    Optional reverse DNS
│   └── CSVLogger.log()   Append to CSV
│
├── Stats                 Thread-safe counters \& tables
├── stats\_printer()       Background thread → periodic summary
└── print\_summary()       Formatted report (live + final)
```

\---

## Troubleshooting

**`Operation not permitted`**
You must run as root: `sudo python specter.py`

**`No such device`**
Check your interface name with `--list-interfaces`. On macOS it's typically `en0`; on Linux `eth0` or `wlan0`.

**Scapy sees no packets on Wi-Fi**
Your wireless card may not support promiscuous mode. Some cards only expose packets addressed to your MAC. Ethernet NICs are more reliable for full capture.

**Windows: `Npcap not found`**
Download and install [Npcap](https://npcap.com/) then restart your terminal.

