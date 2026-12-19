import pytest

from netsentinel.features import FEATURE_COLUMNS, build_features
from netsentinel.parser import read_pcap


@pytest.fixture(scope="module")
def feats(sample):
    return build_features(read_pcap(sample[0]), window=10)


def test_schema_and_uniqueness(feats):
    assert list(feats.columns) == ["window_start", "src_ip", *FEATURE_COLUMNS]
    assert not feats.duplicated(["window_start", "src_ip"]).any()
    assert not feats[FEATURE_COLUMNS].isna().any().any()


def test_ratios_in_range(feats):
    assert feats["syn_ratio"].between(0, 1).all()
    assert (feats["pps"] > 0).all()


def test_attack_signatures_visible(sample, feats):
    truth = sample[1]
    scan = feats[feats["src_ip"] == truth["port_scan"]]["unique_dports"].max()
    flood = feats[feats["src_ip"] == truth["syn_flood"]]["syn_count"].max()
    sweep = feats[feats["src_ip"] == truth["icmp_sweep"]]["icmp_count"].max()
    assert scan >= 500 and flood >= 1000 and sweep >= 200


def test_invalid_window(sample):
    with pytest.raises(ValueError):
        build_features(read_pcap(sample[0]), window=0)
