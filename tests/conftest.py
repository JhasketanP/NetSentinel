import pytest

from netsentinel.synthetic import generate_sample_pcap


@pytest.fixture(scope="session")
def sample(tmp_path_factory):
    """(path, ground_truth) for a labelled synthetic capture."""
    path = tmp_path_factory.mktemp("data") / "sample.pcap"
    truth = generate_sample_pcap(path)
    return path, truth
