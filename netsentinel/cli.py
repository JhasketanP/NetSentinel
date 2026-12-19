"""Command-line interface: ``netsentinel analyze`` and ``netsentinel generate-sample``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .pipeline import analyze
from .report import generate_report
from .synthetic import generate_sample_pcap


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel", description="AI-powered network traffic analysis & anomaly detection"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyse a PCAP/PCAPNG capture")
    a.add_argument("pcap", help="path to capture file")
    a.add_argument("--window", type=float, default=10.0, help="window size in seconds (default 10)")
    a.add_argument("--contamination", type=float, default=0.03,
                   help="expected anomaly fraction, 0-0.5 (default 0.03)")
    a.add_argument("--report", help="write a Markdown diagnostic report to this path")
    a.add_argument("--csv", help="write all scored host-windows to this CSV path")

    g = sub.add_parser("generate-sample", help="create a labelled synthetic demo capture")
    g.add_argument("output", nargs="?", default="sample.pcap")
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--duration", type=float, default=180.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        if args.command == "generate-sample":
            truth = generate_sample_pcap(args.output, seed=args.seed, duration=args.duration)
            print(f"Wrote {args.output}")
            print("Injected attackers:", ", ".join(f"{k}={v}" for k, v in truth.items()))
            return 0

        result = analyze(args.pcap, window=args.window, contamination=args.contamination)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    s = result.summary
    print(f"{result.source}: {s['packets']:,} packets, {s['hosts']} hosts, {s['duration_s']:.0f}s")
    anomalies = result.anomalies
    print(f"{len(anomalies)} anomalies flagged out of {len(result.features)} host-windows\n")
    for _, r in anomalies.iterrows():
        print(f"[{r['severity'].upper():6}] {r['src_ip']:<15} {r['window_start']:%H:%M:%S}  "
              f"{r['pattern']:<20} score={r['anomaly_score']:.3f}")
        print(f"         {r['reasons']}")

    if args.report:
        Path(args.report).write_text(generate_report(result), encoding="utf-8")
        print(f"\nReport written to {args.report}")
    if args.csv:
        result.features.to_csv(args.csv, index=False)
        print(f"CSV written to {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
