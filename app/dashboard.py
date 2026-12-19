"""NetSentinel Streamlit dashboard.  Run:  streamlit run app/dashboard.py"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import altair as alt
import pandas as pd
import streamlit as st

from netsentinel.pipeline import analyze, protocol_distribution, top_talkers
from netsentinel.report import generate_report
from netsentinel.synthetic import generate_sample_pcap

alt.data_transformers.disable_max_rows()
st.set_page_config(page_title="NetSentinel", page_icon="🛡️", layout="wide")


@st.cache_data(show_spinner=False)
def demo_capture() -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "demo.pcap"
        generate_sample_pcap(path)
        return path.read_bytes()


@st.cache_data(show_spinner="Analysing capture…")
def run_analysis(data: bytes, name: str, window: float, contamination: float):
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(data)
        path = f.name
    try:
        return analyze(path, window=window, contamination=contamination, source_name=name)
    finally:
        Path(path).unlink(missing_ok=True)


# ------------------------------------------------------------------ sidebar
st.sidebar.title("🛡️ NetSentinel")
st.sidebar.caption("AI-powered network traffic analysis")
source = st.sidebar.radio("Capture source", ["Demo capture", "Upload PCAP"])
window = st.sidebar.slider("Window size (s)", 1, 60, 10)
contamination = st.sidebar.slider("Sensitivity (expected anomaly %)", 1, 20, 3) / 100

data, name = None, None
if source == "Demo capture":
    data, name = demo_capture(), "demo.pcap (synthetic)"
else:
    upload = st.sidebar.file_uploader("PCAP / PCAPNG", type=["pcap", "pcapng", "cap"])
    if upload:
        data, name = upload.getvalue(), upload.name

st.title("Network Traffic Analysis & Anomaly Detection")
if data is None:
    st.info("Upload a capture in the sidebar, or switch to the demo capture.")
    st.stop()

try:
    result = run_analysis(data, name, float(window), contamination)
except (ValueError, FileNotFoundError) as exc:
    st.error(f"Could not analyse capture: {exc}")
    st.stop()

s, anomalies = result.summary, result.anomalies

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Packets", f"{s['packets']:,}")
c2.metric("Data", f"{s['bytes'] / 1e6:.2f} MB")
c3.metric("Duration", f"{s['duration_s']:.0f} s")
c4.metric("Hosts", s["hosts"])
c5.metric("Anomalies", len(anomalies), help="Flagged host-windows")

tab_overview, tab_timeline, tab_alerts, tab_report = st.tabs(
    ["Overview", "Timeline", "Anomaly alerts", "Diagnostic report"]
)

with tab_overview:
    left, right = st.columns(2)
    proto = protocol_distribution(result.packets)
    with left:
        st.subheader("Protocol distribution")
        st.altair_chart(
            alt.Chart(proto).mark_bar().encode(
                x=alt.X("packets:Q", title="Packets"),
                y=alt.Y("protocol:N", sort="-x", title=None),
                tooltip=["protocol", "packets", "bytes", "share_pct"],
            ),
            use_container_width=True,
        )
    with right:
        st.subheader("Top talkers")
        st.dataframe(top_talkers(result.packets), hide_index=True, use_container_width=True)

with tab_timeline:
    pk = result.packets.copy()
    pk["window_start"] = pd.to_datetime((pk["timestamp"] // result.window) * result.window, unit="s")
    tl = pk.groupby(["window_start", "app_proto"]).size().reset_index(name="packets")
    st.subheader("Traffic volume by protocol")
    st.altair_chart(
        alt.Chart(tl).mark_area().encode(
            x=alt.X("window_start:T", title="Time"),
            y=alt.Y("packets:Q", title="Packets per window"),
            color=alt.Color("app_proto:N", title="Protocol"),
            tooltip=["window_start:T", "app_proto", "packets"],
        ),
        use_container_width=True,
    )
    st.subheader("Anomaly score per host-window")
    st.altair_chart(
        alt.Chart(result.features).mark_circle(size=70).encode(
            x=alt.X("window_start:T", title="Time"),
            y=alt.Y("anomaly_score:Q", title="Anomaly score", scale=alt.Scale(zero=False)),
            color=alt.condition(alt.datum.is_anomaly, alt.value("#e45756"), alt.value("#4c78a8")),
            tooltip=["src_ip", "window_start:T", "anomaly_score", "pattern", "packets"],
        ),
        use_container_width=True,
    )

with tab_alerts:
    if anomalies.empty:
        st.success("No anomalies flagged at this sensitivity.")
    else:
        st.warning(f"{len(anomalies)} suspicious host-windows detected")
        shown = anomalies[["severity", "src_ip", "window_start", "pattern", "anomaly_score", "reasons"]]
        st.dataframe(shown, hide_index=True, use_container_width=True)
        st.download_button("Download scored data (CSV)", result.features.to_csv(index=False),
                           file_name="netsentinel_scored.csv", mime="text/csv")

with tab_report:
    report = generate_report(result)
    st.download_button("Download report (Markdown)", report, file_name="netsentinel_report.md")
    st.markdown(report)
