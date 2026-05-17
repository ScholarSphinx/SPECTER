"""
╔═══════════════════════════════════════════════════════════════╗
║   S.P.E.C.T.E.R.                                              ║
║   Sniffs Packets, Examines Connections, Tracks Every Route    ║
╚═══════════════════════════════════════════════════════════════╝

A Wi-Fi network packet sniffer built with Scapy.
Monitors local traffic, identifies protocols, flags insecure
transmissions, and logs sessions to a timestamped CSV file.

LEGAL NOTICE:
  Only run this tool on networks you own or have explicit
  written permission to monitor. Unauthorized interception
  of network traffic is illegal in most jurisdictions.

REQUIREMENTS:
  pip install scapy colorama
  Run as root / Administrator (raw sockets require elevated privileges)
"""

import csv
import os
import sys
import time
import signal
import socket
import logging
import argparse
import threading
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import (
        sniff, IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest,
        DNS, DNSQR, ARP, Raw, Ether, conf, get_if_list
    )
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except ImportError:
    print("[ERROR] Scapy is not installed. Run:  pip install scapy")
    sys.exit(1)

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    print("[ERROR] Colorama is not installed. Run:  pip install colorama")
    sys.exit(1)


# ── Colour aliases ──────────────────────────────────────────
RED    = Fore.RED    + Style.BRIGHT
YELLOW = Fore.YELLOW + Style.BRIGHT
GREEN  = Fore.GREEN  + Style.BRIGHT
CYAN   = Fore.CYAN   + Style.BRIGHT
BLUE   = Fore.BLUE   + Style.BRIGHT
MAGENTA= Fore.MAGENTA+ Style.BRIGHT
WHITE  = Fore.WHITE  + Style.BRIGHT
DIM    = Style.DIM
RESET  = Style.RESET_ALL

# ── Well-known insecure ports ───────────────────────────────
INSECURE_PORTS: dict[int, str] = {
    21:   "FTP (plaintext credentials)",
    23:   "Telnet (plaintext session)",
    25:   "SMTP (unencrypted mail)",
    80:   "HTTP (unencrypted web traffic)",
    110:  "POP3 (plaintext mail retrieval)",
    143:  "IMAP (plaintext mail access)",
    161:  "SNMP (network management, often v1/v2)",
    512:  "rexec (remote execution, plaintext)",
    513:  "rlogin (plaintext remote login)",
    514:  "RSH / Syslog (plaintext)",
    8080: "HTTP Alternate (unencrypted proxy/web)",
    8888: "HTTP Dev Server (typically unencrypted)",
}

# ── Secure / notable ports for labelling ───────────────────
KNOWN_PORTS: dict[int, str] = {
    22:   "SSH", 53:   "DNS",  443:  "HTTPS", 465:  "SMTPS",
    587:  "SMTP/TLS", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
    27017:"MongoDB", 3389:"RDP", 5900:"VNC",
}

# ── Protocol colour map ─────────────────────────────────────
PROTO_COLOUR: dict[str, str] = {
    "HTTP":   RED,
    "HTTPS":  GREEN,
    "DNS":    CYAN,
    "FTP":    RED,
    "Telnet": RED,
    "SSH":    GREEN,
    "SMTP":   YELLOW,
    "ARP":    MAGENTA,
    "ICMP":   BLUE,
    "UDP":    BLUE,
    "TCP":    WHITE,
    "Other":  DIM,
}


# ── Statistics tracker ──────────────────────────────────────
class Stats:
    def __init__(self):
        self.lock          = threading.Lock()
        self.total         = 0
        self.insecure      = 0
        self.by_protocol   = defaultdict(int)
        self.by_src        = defaultdict(int)
        self.by_dst        = defaultdict(int)
        self.dns_queries   = []
        self.http_hosts    = []
        self.arp_table     = {}   # ip → mac
        self.start_time    = time.time()

    def record(self, proto: str, src: str, dst: str,
               flagged: bool, extra: str = ""):
        with self.lock:
            self.total += 1
            self.by_protocol[proto] += 1
            self.by_src[src] += 1
            self.by_dst[dst] += 1
            if flagged:
                self.insecure += 1

    def uptime(self) -> str:
        secs = int(time.time() - self.start_time)
        return f"{secs // 3600:02d}:{(secs % 3600) // 60:02d}:{secs % 60:02d}"

stats = Stats()


# ── CSV logging ─────────────────────────────────────────────
class CSVLogger:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        with open(self.path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "protocol", "src_ip", "src_port",
                "dst_ip", "dst_port", "length", "flagged",
                "flag_reason", "info"
            ])

    def log(self, row: list):
        with self._lock:
            with open(self.path, "a", newline="") as f:
                csv.writer(f).writerow(row)


# ── Helpers ─────────────────────────────────────────────────

def resolve_host(ip: str) -> str:
    """Best-effort reverse DNS — falls back to raw IP."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ip


def label_port(port: int) -> str:
    if port in INSECURE_PORTS:
        return f"{port}/{INSECURE_PORTS[port]}"
    if port in KNOWN_PORTS:
        return f"{port}/{KNOWN_PORTS[port]}"
    return str(port)


def detect_protocol(pkt) -> str:
    if pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse):
        return "HTTP"
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP):
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        for p in (dport, sport):
            if p == 443:  return "HTTPS"
            if p == 80:   return "HTTP"
            if p == 22:   return "SSH"
            if p == 21:   return "FTP"
            if p == 23:   return "Telnet"
            if p in (25, 587, 465): return "SMTP"
        return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(ICMP): return "ICMP"
    if pkt.haslayer(ARP):  return "ARP"
    return "Other"


def is_insecure(pkt, proto: str) -> tuple[bool, str]:
    """Return (flagged, reason)."""
    if proto in ("HTTP", "FTP", "Telnet"):
        reason = f"Unencrypted {proto} traffic"
        # Escalate if credentials might be visible
        if pkt.haslayer(Raw):
            raw = pkt[Raw].load
            lower = raw.lower() if isinstance(raw, bytes) else b""
            if any(kw in lower for kw in (b"password", b"passwd", b"pass=",
                                           b"pwd=", b"user=", b"login",
                                           b"authorization")):
                return True, f"⚠ POSSIBLE CREDENTIALS in {proto} payload"
        return True, reason

    if pkt.haslayer(TCP):
        for port in (pkt[TCP].dport, pkt[TCP].sport):
            if port in INSECURE_PORTS:
                return True, INSECURE_PORTS[port]

    if pkt.haslayer(UDP):
        for port in (pkt[UDP].dport, pkt[UDP].sport):
            if port in INSECURE_PORTS:
                return True, INSECURE_PORTS[port]

    return False, ""


# ── Packet handler ──────────────────────────────────────────

def handle_packet(pkt, logger: CSVLogger, verbose: bool,
                  resolve: bool, show_only_flagged: bool):

    now = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    proto = detect_protocol(pkt)

    # ── ARP layer ──
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        src_ip, dst_ip   = arp.psrc, arp.pdst
        src_mac           = arp.hwsrc
        op = "WHO-HAS" if arp.op == 1 else "IS-AT"

        with stats.lock:
            stats.arp_table[src_ip] = src_mac

        colour = PROTO_COLOUR["ARP"]
        line = (f"{DIM}{now}{RESET}  {colour}ARP{RESET}  "
                f"{src_ip} ({src_mac})  {op}  {dst_ip}")

        stats.record("ARP", src_ip, dst_ip, False)
        if not show_only_flagged:
            print(line)
        logger.log([now, "ARP", src_ip, "", dst_ip, "", "", False, "", op])
        return

    # ── IP layer ──
    if not (pkt.haslayer(IP) or pkt.haslayer(IPv6)):
        return

    ip_layer = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6]
    src_ip   = ip_layer.src
    dst_ip   = ip_layer.dst
    length   = len(pkt)

    src_port = dst_port = ""
    if pkt.haslayer(TCP):
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport

    flagged, flag_reason = is_insecure(pkt, proto)
    extra_info = ""

    # ── DNS query extraction ──
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode(errors="replace").rstrip(".")
        extra_info = f"query={qname}"
        with stats.lock:
            stats.dns_queries.append(qname)

    # ── HTTP host extraction ──
    if pkt.haslayer(HTTPRequest):
        try:
            host   = pkt[HTTPRequest].Host
            path   = pkt[HTTPRequest].Path
            method = pkt[HTTPRequest].Method
            if isinstance(host,   bytes): host   = host.decode(errors="replace")
            if isinstance(path,   bytes): path   = path.decode(errors="replace")
            if isinstance(method, bytes): method = method.decode(errors="replace")
            extra_info = f"{method} http://{host}{path}"
            with stats.lock:
                stats.http_hosts.append(host)
        except Exception:
            pass

    colour  = PROTO_COLOUR.get(proto, DIM)
    src_lbl = resolve_host(src_ip) if resolve else src_ip
    dst_lbl = resolve_host(dst_ip) if resolve else dst_ip

    sp_lbl  = label_port(src_port) if src_port != "" else ""
    dp_lbl  = label_port(dst_port) if dst_port != "" else ""

    src_str = f"{src_lbl}:{sp_lbl}" if sp_lbl else src_lbl
    dst_str = f"{dst_lbl}:{dp_lbl}" if dp_lbl else dst_lbl

    flag_str = ""
    if flagged:
        flag_str = f"  {RED}[!] {flag_reason}{RESET}"

    if show_only_flagged and not flagged:
        stats.record(proto, src_ip, dst_ip, flagged)
        logger.log([now, proto, src_ip, src_port, dst_ip, dst_port,
                    length, flagged, flag_reason, extra_info])
        return

    info_str = f"  {DIM}{extra_info}{RESET}" if extra_info else ""

    line = (f"{DIM}{now}{RESET}  "
            f"{colour}{proto:<7}{RESET}  "
            f"{src_str:<40}  →  {dst_str:<40}  "
            f"{DIM}{length:>5}B{RESET}"
            f"{flag_str}{info_str}")

    print(line)

    stats.record(proto, src_ip, dst_ip, flagged)
    logger.log([now, proto, src_ip, src_port, dst_ip, dst_port,
                length, flagged, flag_reason, extra_info])


# ── Live stats dashboard (printed every N seconds) ─────────

def stats_printer(interval: int, stop_event: threading.Event):
    while not stop_event.wait(interval):
        print_summary(final=False)


def print_summary(final: bool = True):
    tag = "FINAL REPORT" if final else "── LIVE STATS"
    with stats.lock:
        total    = stats.total
        insecure = stats.insecure
        uptime   = stats.uptime()
        proto_tb = dict(sorted(stats.by_protocol.items(),
                                key=lambda x: x[1], reverse=True)[:8])
        top_src  = sorted(stats.by_src.items(),
                          key=lambda x: x[1], reverse=True)[:5]
        top_dst  = sorted(stats.by_dst.items(),
                          key=lambda x: x[1], reverse=True)[:5]
        dns_last = stats.dns_queries[-5:]
        http_last= stats.http_hosts[-5:]
        arp_devs = dict(list(stats.arp_table.items())[:8])

    sep = "─" * 70
    print(f"\n{CYAN}{sep}")
    print(f"  S.P.E.C.T.E.R.  {tag}  │  uptime {uptime}")
    print(f"{sep}{RESET}")
    print(f"  Packets captured : {WHITE}{total}{RESET}")
    print(f"  Insecure flagged : {RED}{insecure}{RESET}"
          + (f"  ({insecure/total*100:.1f}%)" if total else ""))

    print(f"\n  {CYAN}Protocol breakdown:{RESET}")
    for proto, count in proto_tb.items():
        bar = "█" * min(count, 40)
        colour = PROTO_COLOUR.get(proto, DIM)
        print(f"    {colour}{proto:<10}{RESET} {bar} {count}")

    if top_src:
        print(f"\n  {CYAN}Top talkers (src):{RESET}")
        for ip, cnt in top_src:
            print(f"    {ip:<40} {cnt} pkts")

    if top_dst:
        print(f"\n  {CYAN}Top destinations:{RESET}")
        for ip, cnt in top_dst:
            print(f"    {ip:<40} {cnt} pkts")

    if dns_last:
        print(f"\n  {CYAN}Recent DNS queries:{RESET}")
        for q in dns_last:
            print(f"    {q}")

    if http_last:
        print(f"\n  {YELLOW}Recent HTTP hosts (unencrypted!):{RESET}")
        for h in http_last:
            print(f"    {RED}{h}{RESET}")

    if arp_devs:
        print(f"\n  {CYAN}ARP device table:{RESET}")
        for ip, mac in arp_devs.items():
            print(f"    {ip:<20} {mac}")

    print(f"{CYAN}{sep}{RESET}\n")


# ── Banner ──────────────────────────────────────────────────

def print_banner(iface: str, output_file: str):
    banner = r"""
  ███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗
  ██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
  ███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝
  ╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗
  ███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║
  ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
  Sniffs Packets, Examines Connections, Tracks Every Route
    """
    print(CYAN + banner + RESET)
    print(f"  Interface : {WHITE}{iface}{RESET}")
    print(f"  Log file  : {WHITE}{output_file}{RESET}")
    print(f"  {RED}Only use on networks you own or have permission to monitor.{RESET}")
    print(f"  Press {WHITE}Ctrl+C{RESET} to stop and print final report.\n")


# ── CLI ─────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="S.P.E.C.T.E.R. — Network Packet Sniffer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python specter.py                         # default interface, all traffic
  sudo python specter.py -i eth0                 # specific interface
  sudo python specter.py --filter "tcp port 80"  # BPF filter
  sudo python specter.py --flagged-only          # only show insecure packets
  sudo python specter.py --resolve               # reverse-DNS IPs (slow)
  sudo python specter.py --stats-interval 30     # live stats every 30s
        """
    )
    parser.add_argument("-i", "--interface",
        default=None,
        help="Network interface to sniff on (default: auto-detect)")
    parser.add_argument("-f", "--filter",
        default=None,
        help="BPF packet filter expression (e.g. 'tcp port 80')")
    parser.add_argument("-c", "--count",
        type=int, default=0,
        help="Number of packets to capture then stop (0 = unlimited)")
    parser.add_argument("-o", "--output",
        default=None,
        help="CSV output file path (default: specter_<timestamp>.csv)")
    parser.add_argument("--flagged-only",
        action="store_true",
        help="Only display insecure / flagged packets")
    parser.add_argument("--resolve",
        action="store_true",
        help="Reverse-DNS resolve IP addresses (adds latency)")
    parser.add_argument("--stats-interval",
        type=int, default=60,
        help="Print live stats every N seconds (default: 60, 0 = off)")
    parser.add_argument("--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit")
    return parser.parse_args()


# ── Entry point ─────────────────────────────────────────────

def main():
    args = parse_args()

    if args.list_interfaces:
        print(f"\n{CYAN}Available interfaces:{RESET}")
        for iface in get_if_list():
            print(f"  {iface}")
        sys.exit(0)

    # Root / admin check
    if os.geteuid() != 0:
        print(f"{RED}[ERROR]{RESET} SPECTER requires root privileges.")
        print("  Run with:  sudo python specter.py")
        sys.exit(1)

    iface  = args.interface or conf.iface
    output = args.output or f"specter_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    print_banner(iface, output)

    logger = CSVLogger(output)

    # Live stats thread
    stop_event = threading.Event()
    if args.stats_interval > 0:
        stats_thread = threading.Thread(
            target=stats_printer,
            args=(args.stats_interval, stop_event),
            daemon=True
        )
        stats_thread.start()

    def on_packet(pkt):
        handle_packet(
            pkt,
            logger=logger,
            verbose=False,
            resolve=args.resolve,
            show_only_flagged=args.flagged_only
        )

    def shutdown(sig, frame):
        stop_event.set()
        print(f"\n{YELLOW}Stopping capture…{RESET}")
        print_summary(final=True)
        print(f"\n{GREEN}Log saved to: {output}{RESET}\n")
        sys.exit(0)

    signal.signal(signal.SIGINT,  shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        sniff(
            iface=iface,
            filter=args.filter,
            prn=on_packet,
            count=args.count if args.count > 0 else 0,
            store=False       # don't buffer packets in memory
        )
    except PermissionError:
        print(f"{RED}[ERROR]{RESET} Permission denied. Run as root/sudo.")
        sys.exit(1)
    except OSError as e:
        print(f"{RED}[ERROR]{RESET} {e}")
        print(f"  Available interfaces: {get_if_list()}")
        sys.exit(1)

    # Reached only if --count was set
    stop_event.set()
    print_summary(final=True)
    print(f"\n{GREEN}Log saved to: {output}{RESET}\n")


if __name__ == "__main__":
    main()
