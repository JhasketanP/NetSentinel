"""End-to-end analysis pipeline plus summary statistics shared by the CLI and dashboard."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from .detector import AnomalyDetector
from .features import build_features
from .parser import read_pcap


@dataclass
class AnalysisResult:
    source: str
    packets: pd.DataFrame
    features: pd.DataFrame  # scored
    window: float
    contamination: float
    detector: AnomalyDetector

    @property
    def anomalies(self) -> pd.DataFrame:
        flagged = self.features[self.features["is_anomaly"]]
        return flagged.sort_values("anomaly_score", ascending=False).reset_index(drop=True)

    @property
    def summary(self) -> dict:
        return capture_summary(self.packets)


def analyze_packets(
    packets: pd.DataFrame,
    window: float = 10.0,
    contamination: float = 0.03,
    source: str = "capture",
) -> AnalysisResult:
    feats = build_features(packets, window=window)
    detector = AnomalyDetector(contamination=contamination)
    scored = detector.fit_score(feats)
    return AnalysisResult(source, packets, scored, window, contamination, detector)


def analyze(
    path: str | Path,
    window: float = 10.0,
    contamination: float = 0.03,
    source_name: str | None = None,
) -> AnalysisResult:
    packets = read_pcap(path)
    return analyze_packets(packets, window, contamination, source_name or Path(path).name)


def capture_summary(packets: pd.DataFrame) -> dict:
    start, end = packets["timestamp"].min(), packets["timestamp"].max()
    return {
        "packets": int(len(packets)),
        "bytes": int(packets["length"].sum()),
        "start": pd.to_datetime(start, unit="s"),
        "end": pd.to_datetime(end, unit="s"),
        "duration_s": float(end - start),
        "hosts": int(pd.concat([packets["src"], packets["dst"]]).nunique()),
    }


def protocol_distribution(packets: pd.DataFrame, by: str = "app_proto") -> pd.DataFrame:
    dist = (
        packets.groupby(by)
        .agg(packets=("length", "size"), bytes=("length", "sum"))
        .reset_index()
        .rename(columns={by: "protocol"})
        .sort_values("packets", ascending=False)
        .reset_index(drop=True)
    )
    dist["share_pct"] = (100 * dist["packets"] / dist["packets"].sum()).round(2)
    return dist


def top_talkers(packets: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    return (
        packets.groupby("src")
        .agg(packets=("length", "size"), bytes=("length", "sum"), unique_dsts=("dst", "nunique"))
        .reset_index()
        .rename(columns={"src": "host"})
        .sort_values("packets", ascending=False)
        .head(n)
        .reset_index(drop=True)
    )
