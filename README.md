# NetSentinel# 🛡️ NetSentinel

[README.md](https://github.com/user-attachments/files/36596771/README.md)

**AI-powered network traffic analysis and anomaly detection.**
NetSentinel parses packet captures (PCAP/PCAPNG), profiles per-host behaviour in time windows, flags abnormal communication patterns with an **Isolation Forest**, and explains *why* each alert fired — via a CLI, a Markdown diagnostic report, and an interactive **Streamlit** dashboard.

![CI](https://github.com/YOUR_USERNAME/netsentinel/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

<!-- Add a screenshot after running the dashboard: ![Dashboard](docs/dashboard.png) -->

## Features

- **Packet analysis** – streaming Scapy parser for IPv4/IPv6/ARP; TCP, UDP, ICMP and application-protocol labelling (DNS, HTTP(S), SSH, …).
- **Behavioural feature engineering** – per (time window, source host): volume, packets/sec, packet-size stats, fan-out, port diversity, distinct services, SYN ratio, ICMP and DNS counts.
- **Unsupervised anomaly detection** – scikit-learn Isolation Forest; no labelled attack data required.
- **Explainable alerts** – each alert lists the features that deviate most (robust z-scores via median/MAD), a heuristic pattern label (port scan, SYN flood, ICMP sweep, DNS burst) and a severity.
- **Interactive dashboard** – protocol distribution, top talkers, traffic timeline, anomaly-score plot, alert table, downloadable CSV/Markdown report.
- **Reproducible demo** – built-in generator creates a realistic capture with injected, labelled attacks, so the project runs without any sensitive data.
- **Tested** – 23 pytest tests (parser, features, detector, report, CLI, dashboard smoke test) run in GitHub Actions on Python 3.10–3.12.

## Architecture

```mermaid
flowchart LR
    A[PCAP / PCAPNG] --> B[parser.py<br/>Scapy streaming reader]
    B --> C[features.py<br/>window × host features]
    C --> D[detector.py<br/>Isolation Forest + explanations]
    D --> E[pipeline.py<br/>AnalysisResult]
    E --> F[cli.py]
    E --> G[report.py<br/>Markdown report]
    E --> H[app/dashboard.py<br/>Streamlit]
```

## Quick start

```bash
git clone https://github.com/YOUR_USERNAME/netsentinel.git
cd netsentinel
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

### Dashboard

```bash
streamlit run app/dashboard.py
```
Starts with a built-in demo capture; upload your own `.pcap`/`.pcapng` from the sidebar.

### CLI

```bash
netsentinel generate-sample demo.pcap
netsentinel analyze demo.pcap --contamination 0.05 --report report.md --csv scored.csv
```

Example output on the synthetic capture (11k packets, 3 injected attacks):

```
8 anomalies flagged out of 155 host-windows

[HIGH  ] 10.0.0.77  SYN flood   score=0.814
         syn_count=3000 (+47.4 robust σ); pps=300 (+47.3 robust σ); ...
[HIGH  ] 10.0.0.99  Port scan   score=0.811
         unique_dports=1024 (+49.9 robust σ); unique_services=1024 (+49.9 robust σ); ...
[HIGH  ] 10.0.0.88  ICMP sweep  score=0.788
         icmp_count=254 (+50.0 robust σ); unique_dsts=254 (+49.8 robust σ)
[MEDIUM] 10.0.0.16  Behavioural outlier  score=0.585
         multivariate outlier (no single dominant feature)
```

### Use as a library

```python
from netsentinel.pipeline import analyze

result = analyze("capture.pcap", window=10, contamination=0.03)
print(result.anomalies[["src_ip", "window_start", "pattern", "reasons"]])
```

## How it works

1. **Parse** – `read_pcap` streams packets into a compact DataFrame (timestamp, endpoints, transport/app protocol, ports, length, TCP flags).
2. **Featurise** – packets are bucketed into fixed windows (default 10 s) per source IP, producing 12 behavioural features.
3. **Detect** – an Isolation Forest scores every host-window. Points isolated with fewer random splits are more anomalous. `contamination` sets the expected anomaly fraction (dashboard "sensitivity").
4. **Explain** – robust z-scores against the population median/MAD rank which features drive each alert; rule-based triage maps feature signatures to a pattern label and severity.
5. **Report** – results go to the dashboard, a Markdown report with recommended actions, or CSV.

## Project structure

```
netsentinel/
├── netsentinel/        # parser, features, detector, pipeline, report, synthetic, cli
├── app/dashboard.py    # Streamlit UI
├── tests/              # pytest suite
├── .github/workflows/  # CI
└── pyproject.toml
```

## Testing

```bash
pytest -v
```

The suite generates a labelled capture and asserts that the detector flags all three injected attackers, labels them correctly, keeps false positives on benign hosts low, and that reports, CLI and dashboard work end to end.

## Limitations & future work

- Unsupervised detection finds **statistical outliers, not confirmed attacks**; expect benign outliers and tune sensitivity per network.
- Pattern labels are heuristic thresholds, not a trained classifier.
- Evaluated on synthetic traffic; next step is benchmarking on public datasets (e.g. CIC-IDS2017, UNSW-NB15).
- Ideas: flow-level (5-tuple) features, DNS/TLS metadata, live capture mode, model comparison (LOF, autoencoder), Docker image.

## License

MIT
