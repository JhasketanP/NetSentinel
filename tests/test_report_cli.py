from netsentinel.cli import main
from netsentinel.pipeline import analyze
from netsentinel.report import generate_report


def test_report_contents(sample):
    path, truth = sample
    report = generate_report(analyze(path, contamination=0.05))
    for expected in ("# NetSentinel Diagnostic Report", "Protocol distribution",
                     truth["port_scan"], "Port scan", "Recommended actions"):
        assert expected in report


def test_cli_end_to_end(tmp_path, capsys):
    pcap, report, csv = tmp_path / "s.pcap", tmp_path / "r.md", tmp_path / "o.csv"
    assert main(["generate-sample", str(pcap)]) == 0
    assert main(["analyze", str(pcap), "--contamination", "0.05",
                 "--report", str(report), "--csv", str(csv)]) == 0
    assert report.read_text().startswith("# NetSentinel")
    assert "anomaly_score" in csv.read_text().splitlines()[0]
    assert "anomalies flagged" in capsys.readouterr().out


def test_cli_missing_file(capsys):
    assert main(["analyze", "nope.pcap"]) == 1
    assert "error" in capsys.readouterr().err
