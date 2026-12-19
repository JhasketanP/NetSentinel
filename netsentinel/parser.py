"""Packet capture parsing: PCAP/PCAPNG -> tidy pandas DataFrame (via Scapy)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader

COLUMNS = [
    "timestamp",
    "src",
    "dst",
    "transport",
    "app_proto",
    "sport",
    "dport",
    "length",
    "tcp_flags",
]

WELL_KNOWN_PORTS = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 3306: "MYSQL", 3389: "RDP",
    5432: "POSTGRES", 8080: "HTTP",
}


def app_protocol(transport: str, sport: int | None, dport: int | None) -> str:
    """Best-effort application protocol label from well-known ports."""
    if transport in ("TCP", "UDP"):
        for port in (dport, sport):
            if port in WELL_KNOWN_PORTS:
                return WELL_KNOWN_PORTS[port]
    return transport


def _parse_packet(pkt) -> dict | None:
    """Convert one Scapy packet into a flat record (None if not analysable)."""
    record = {
        "timestamp": float(pkt.time),
        "length": len(pkt),
        "sport": None,
        "dport": None,
        "tcp_flags": None,
    }

    if pkt.haslayer(IP):
        record["src"], record["dst"] = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        record["src"], record["dst"] = pkt[IPv6].src, pkt[IPv6].dst
    elif pkt.haslayer(ARP):
        record["src"], record["dst"] = pkt[ARP].psrc, pkt[ARP].pdst
        record["transport"] = record["app_proto"] = "ARP"
        return record
    else:
        return None

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        record.update(transport="TCP", sport=int(tcp.sport), dport=int(tcp.dport),
                      tcp_flags=int(tcp.flags))
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        record.update(transport="UDP", sport=int(udp.sport), dport=int(udp.dport))
    elif pkt.haslayer(ICMP):
        record["transport"] = "ICMP"
    else:
        record["transport"] = "OTHER"

    record["app_proto"] = app_protocol(record["transport"], record["sport"], record["dport"])
    return record


def read_pcap(path: str | Path, max_packets: int | None = None) -> pd.DataFrame:
    """Stream a PCAP/PCAPNG file into a DataFrame sorted by timestamp.

    Packets are read lazily so large captures do not need to fit in memory
    as Scapy objects; only the compact per-packet records are kept.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Capture not found: {path}")

    records: list[dict] = []
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            rec = _parse_packet(pkt)
            if rec is not None:
                records.append(rec)
            if max_packets and len(records) >= max_packets:
                break

    if not records:
        raise ValueError(f"No IP/IPv6/ARP packets could be parsed from {path.name}")

    df = pd.DataFrame.from_records(records, columns=COLUMNS)
    for col in ("sport", "dport", "tcp_flags"):
        df[col] = pd.to_numeric(df[col])
    return df.sort_values("timestamp", kind="stable").reset_index(drop=True)
