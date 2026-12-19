"""Markdown diagnostic report generation."""

from __future__ import annotations

from datetime import datetime, timezone

from .pipeline import AnalysisResult, protocol_distribution, top_talkers

RECOMMENDATIONS = {
    "Port scan": "Host probed many ports with SYN packets. Confirm whether it is an approved scanner; "
                 "otherwise isolate the host, review firewall logs, and consider rate-limiting new connections.",
    "SYN flood": "Very high SYN volume to few services. Check target availability, enable SYN cookies, "
                 "and apply upstream rate limits or filtering.",
    "ICMP sweep": "Host pinged many addresses (network discovery). Verify it is expected tooling; "
                  "consider restricting ICMP echo at network boundaries.",
    "DNS burst": "Unusually high DNS query volume. Inspect queried domains for tunnelling or malware beaconing.",
    "Behavioural outlier": "Traffic deviates from the host population without matching a known pattern. "
                           "Inspect the flows manually for context.",
}


def _table(headers: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def generate_report(result: AnalysisResult, top_n: int = 10) -> str:
    s = result.summary
    anomalies = result.anomalies
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    out = [
        "# NetSentinel Diagnostic Report",
        "",
        f"- **Source:** {result.source}",
        f"- **Generated:** {now}",
        f"- **Window size:** {result.window:g}s | **Contamination:** {result.contamination}",
        f"- **Host-windows analysed:** {len(result.features)} | **Anomalies flagged:** {len(anomalies)}",
        "",
        "## Capture summary",
        "",
        _table(
            ["Metric", "Value"],
            [
                ["Packets", f"{s['packets']:,}"],
                ["Bytes", f"{s['bytes']:,}"],
                ["Duration", f"{s['duration_s']:.1f}s"],
                ["Unique hosts", s["hosts"]],
                ["Start", s["start"].strftime("%Y-%m-%d %H:%M:%S")],
                ["End", s["end"].strftime("%Y-%m-%d %H:%M:%S")],
            ],
        ),
        "",
        "## Protocol distribution",
        "",
        _table(
            ["Protocol", "Packets", "Bytes", "Share %"],
            [[r.protocol, f"{r.packets:,}", f"{r.bytes:,}", r.share_pct]
             for r in protocol_distribution(result.packets).itertuples()],
        ),
        "",
        "## Top talkers",
        "",
        _table(
            ["Host", "Packets", "Bytes", "Unique destinations"],
            [[r.host, f"{r.packets:,}", f"{r.bytes:,}", r.unique_dsts]
             for r in top_talkers(result.packets, top_n).itertuples()],
        ),
        "",
        "## Anomaly findings",
        "",
    ]

    if anomalies.empty:
        out.append("No anomalies flagged at the current sensitivity.")
    else:
        out.append(_table(
            ["#", "Severity", "Source", "Window start", "Pattern", "Score", "Evidence"],
            [
                [i, r["severity"].upper(), r["src_ip"], r["window_start"].strftime("%H:%M:%S"),
                 r["pattern"], f"{r['anomaly_score']:.3f}", r["reasons"]]
                for i, (_, r) in enumerate(anomalies.iterrows(), 1)
            ],
        ))
        out += ["", "## Recommended actions", ""]
        for pattern in anomalies["pattern"].unique():
            hosts = ", ".join(sorted(anomalies.loc[anomalies["pattern"] == pattern, "src_ip"].unique()))
            out.append(f"- **{pattern}** ({hosts}): {RECOMMENDATIONS[pattern]}")

    out += [
        "",
        "---",
        "*Unsupervised detection flags statistical outliers, not confirmed attacks. "
        "Validate findings before taking action.*",
        "",
    ]
    return "\n".join(out)
