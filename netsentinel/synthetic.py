"""Synthetic capture generator: realistic baseline traffic plus injected, labelled attacks.

Lets anyone try NetSentinel without sensitive real captures and gives the test
suite ground truth. All addresses are private/documentation ranges.
"""

from __future__ import annotations

import random
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

BASE_TS = 1_700_000_000.0  # multiple of 10 -> windows align cleanly
CLIENTS = [f"10.0.0.{i}" for i in range(10, 18)]
SERVERS = ["142.250.77.14", "151.101.1.69", "104.16.132.229", "93.184.216.34"]
DNS_SERVER = "10.0.0.2"
VICTIM = "10.0.0.5"

GROUND_TRUTH = {
    "port_scan": "10.0.0.99",
    "syn_flood": "10.0.0.77",
    "icmp_sweep": "10.0.0.88",
}

_ETH = dict(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
FLAG_S, FLAG_A, FLAG_PA, FLAG_FA = 0x02, 0x10, 0x18, 0x11


def _pkt(ts: float, layer3, payload: int = 0):
    pkt = Ether(**_ETH) / layer3
    if payload:
        pkt = pkt / Raw(b"x" * payload)
    pkt.time = ts
    return pkt


def _baseline(rng: random.Random, duration: float) -> list:
    packets = []
    for client in CLIENTS:
        t = BASE_TS + rng.uniform(0, 2)
        while t < BASE_TS + duration:
            t += rng.expovariate(1.0)  # ~1 event per second per client
            if rng.random() < 0.35:
                q = IP(src=client, dst=DNS_SERVER) / UDP(sport=rng.randint(20000, 60000), dport=53)
                packets.append(_pkt(t, q, rng.randint(30, 60)))
                continue
            server, dport = rng.choice(SERVERS), rng.choice([443, 443, 443, 80])
            sport = rng.randint(20000, 60000)
            ip = lambda: IP(src=client, dst=server)  # noqa: E731
            packets.append(_pkt(t, ip() / TCP(sport=sport, dport=dport, flags=FLAG_S)))
            t += rng.uniform(0.01, 0.05)
            packets.append(_pkt(t, ip() / TCP(sport=sport, dport=dport, flags=FLAG_A)))
            for _ in range(rng.randint(2, 8)):
                t += rng.uniform(0.01, 0.1)
                packets.append(_pkt(t, ip() / TCP(sport=sport, dport=dport, flags=FLAG_PA),
                                    rng.randint(100, 1400)))
            t += rng.uniform(0.01, 0.05)
            packets.append(_pkt(t, ip() / TCP(sport=sport, dport=dport, flags=FLAG_FA)))
    return packets


def _port_scan(rng: random.Random) -> list:
    src = GROUND_TRUTH["port_scan"]
    return [
        _pkt(BASE_TS + 61 + i * 0.008,
             IP(src=src, dst=VICTIM) / TCP(sport=rng.randint(40000, 60000), dport=port, flags=FLAG_S))
        for i, port in enumerate(range(1, 1025))
    ]


def _syn_flood(rng: random.Random) -> list:
    src = GROUND_TRUTH["syn_flood"]
    return [
        _pkt(BASE_TS + 120.5 + i * (4.0 / 3000),
             IP(src=src, dst=VICTIM) / TCP(sport=rng.randint(1024, 65535), dport=80, flags=FLAG_S))
        for i in range(3000)
    ]


def _icmp_sweep() -> list:
    src = GROUND_TRUTH["icmp_sweep"]
    return [
        _pkt(BASE_TS + 151 + i * 0.01, IP(src=src, dst=f"10.0.0.{i + 1}") / ICMP(), 32)
        for i in range(254)
    ]


def generate_sample_pcap(path: str | Path, seed: int = 7, duration: float = 180.0) -> dict:
    """Write a labelled demo capture to ``path`` and return the ground-truth attacker IPs."""
    rng = random.Random(seed)
    packets = _baseline(rng, duration)
    if duration >= 160:
        packets += _port_scan(rng) + _syn_flood(rng) + _icmp_sweep()
    packets.sort(key=lambda p: float(p.time))
    wrpcap(str(path), packets)
    return dict(GROUND_TRUTH)
