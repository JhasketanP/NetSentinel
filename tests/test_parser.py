import pytest
from scapy.utils import wrpcap

from netsentinel.parser import COLUMNS, app_protocol, read_pcap


def test_read_pcap_schema_and_order(sample):
    df = read_pcap(sample[0])
    assert list(df.columns) == COLUMNS
    assert len(df) > 5000
    assert df["timestamp"].is_monotonic_increasing
    assert {"TCP", "UDP", "ICMP"} <= set(df["transport"])
    assert {"DNS", "HTTPS", "HTTP"} <= set(df["app_proto"])


def test_max_packets(sample):
    assert len(read_pcap(sample[0], max_packets=100)) == 100


def test_missing_file():
    with pytest.raises(FileNotFoundError):
        read_pcap("does_not_exist.pcap")


def test_empty_capture(tmp_path):
    path = tmp_path / "empty.pcap"
    wrpcap(str(path), [])
    with pytest.raises(ValueError):
        read_pcap(path)


@pytest.mark.parametrize(
    "transport,sport,dport,expected",
    [("TCP", 50000, 443, "HTTPS"), ("UDP", 53, 40000, "DNS"), ("TCP", 1, 2, "TCP"), ("ICMP", None, None, "ICMP")],
)
def test_app_protocol(transport, sport, dport, expected):
    assert app_protocol(transport, sport, dport) == expected
