"""Feature engineering: packets -> one behavioural feature vector per (time window, source host)."""

from __future__ import annotations

import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "packets",          # volume
    "total_bytes",
    "pps",              # packets per second within the window
    "mean_len",
    "std_len",
    "unique_dsts",      # fan-out
    "unique_dports",    # port diversity (scans)
    "unique_services",  # distinct dst:port pairs (connection frequency)
    "syn_count",        # TCP connection attempts
    "syn_ratio",
    "icmp_count",
    "dns_count",
]

TCP_SYN, TCP_ACK = 0x02, 0x10


def build_features(packets: pd.DataFrame, window: float = 10.0) -> pd.DataFrame:
    """Aggregate packets into fixed time windows per source IP.

    Windows are aligned to multiples of ``window`` seconds so results are
    reproducible regardless of where a capture starts.
    """
    if packets.empty:
        raise ValueError("No packets to analyse")
    if window <= 0:
        raise ValueError("window must be positive")

    df = packets[packets["src"].notna()].copy()
    flags = df["tcp_flags"].fillna(0).astype(int)
    df["is_syn"] = (
        (df["transport"] == "TCP") & ((flags & TCP_SYN) > 0) & ((flags & TCP_ACK) == 0)
    )
    df["is_icmp"] = df["transport"] == "ICMP"
    df["is_dns"] = df["app_proto"] == "DNS"
    df["service"] = df["dst"].astype(str) + ":" + df["dport"].astype("Int64").astype(str)
    df["window_idx"] = np.floor(df["timestamp"] / window).astype("int64")

    feats = (
        df.groupby(["window_idx", "src"], sort=True)
        .agg(
            packets=("length", "size"),
            total_bytes=("length", "sum"),
            mean_len=("length", "mean"),
            std_len=("length", "std"),
            unique_dsts=("dst", "nunique"),
            unique_dports=("dport", "nunique"),
            unique_services=("service", "nunique"),
            syn_count=("is_syn", "sum"),
            icmp_count=("is_icmp", "sum"),
            dns_count=("is_dns", "sum"),
        )
        .reset_index()
    )

    feats["std_len"] = feats["std_len"].fillna(0.0)
    feats["pps"] = feats["packets"] / window
    feats["syn_ratio"] = feats["syn_count"] / feats["packets"]
    feats["window_start"] = pd.to_datetime(feats["window_idx"] * window, unit="s")
    feats = feats.rename(columns={"src": "src_ip"})

    for col in ("syn_count", "icmp_count", "dns_count"):
        feats[col] = feats[col].astype(int)

    return feats[["window_start", "src_ip", *FEATURE_COLUMNS]]
