import pytest

from netsentinel.detector import AnomalyDetector
from netsentinel.features import build_features
from netsentinel.parser import read_pcap
from netsentinel.pipeline import analyze


def test_flags_all_injected_attackers(sample):
    path, truth = sample
    result = analyze(path, window=10, contamination=0.05)
    flagged = set(result.anomalies["src_ip"])
    assert set(truth.values()) <= flagged


def test_patterns_classified(sample):
    path, truth = sample
    anomalies = analyze(path, window=10, contamination=0.05).anomalies
    pattern = lambda ip: set(anomalies.loc[anomalies["src_ip"] == ip, "pattern"])  # noqa: E731
    assert "Port scan" in pattern(truth["port_scan"])
    assert "SYN flood" in pattern(truth["syn_flood"])
    assert "ICMP sweep" in pattern(truth["icmp_sweep"])


def test_benign_clients_mostly_clean(sample):
    path, truth = sample
    feats = analyze(path, window=10, contamination=0.05).features
    benign = feats[~feats["src_ip"].isin(truth.values())]
    assert benign["is_anomaly"].mean() < 0.05


def test_explanations_and_severity(sample):
    anomalies = analyze(sample[0], window=10, contamination=0.05).anomalies
    assert (anomalies["reasons"] != "").all()
    assert set(anomalies["severity"]) <= {"medium", "high"}
    assert "high" in set(anomalies["severity"])


def test_save_load_roundtrip(sample, tmp_path):
    feats = build_features(read_pcap(sample[0]))
    det = AnomalyDetector().fit(feats)
    det.save(tmp_path / "model.joblib")
    loaded = AnomalyDetector.load(tmp_path / "model.joblib")
    assert (det.score(feats)["is_anomaly"] == loaded.score(feats)["is_anomaly"]).all()


def test_requires_enough_samples(sample):
    feats = build_features(read_pcap(sample[0])).head(5)
    with pytest.raises(ValueError):
        AnomalyDetector().fit(feats)


def test_score_before_fit(sample):
    feats = build_features(read_pcap(sample[0]))
    with pytest.raises(RuntimeError):
        AnomalyDetector().score(feats)
