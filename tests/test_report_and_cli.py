import csv
import io
import json

from ioc_enricher import cli
from ioc_enricher.models import IOC, EnrichmentResult, IOCType, ProviderResult, Verdict
from ioc_enricher.report import render

RESULTS = [
    EnrichmentResult(
        IOC("8.8.8.8", IOCType.IPV4),
        Verdict.CLEAN,
        [ProviderResult("VirusTotal", Verdict.CLEAN, "0/90 engines malicious", link="https://vt/ip")],
    ),
    EnrichmentResult(
        IOC("bad.example", IOCType.DOMAIN),
        Verdict.MALICIOUS,
        [
            ProviderResult("VirusTotal", Verdict.MALICIOUS, "12/90 engines malicious", link="https://vt/d"),
            ProviderResult("AlienVault OTX", Verdict.UNKNOWN, "lookup failed", error="HTTP 500"),
        ],
    ),
    EnrichmentResult(IOC("10.0.0.1", IOCType.IPV4), Verdict.UNKNOWN, note="skipped: private/reserved IP address"),
]


def test_table():
    out = render(RESULTS, "table")
    assert "bad.example" in out
    assert "MALICIOUS" in out
    assert "ERROR" in out and "HTTP 500" in out
    assert "Total: 3 | malicious: 1" in out
    assert "\033[" not in out  # no colour codes unless requested


def test_json_roundtrip():
    data = json.loads(render(RESULTS, "json"))
    assert [r["verdict"] for r in data["results"]] == ["CLEAN", "MALICIOUS", "UNKNOWN"]
    assert data["results"][1]["results"][1]["error"] == "HTTP 500"


def test_csv_has_one_row_per_provider_result():
    rows = list(csv.DictReader(io.StringIO(render(RESULTS, "csv"))))
    assert len(rows) == 4
    assert rows[2]["provider_verdict"] == "ERROR"


def test_markdown_is_sorted_by_severity():
    md = render(RESULTS, "md")
    lines = [line for line in md.splitlines() if line.startswith("| `")]
    assert lines[0].startswith("| `bad.example`")
    assert "| IOC | Type | Verdict | VirusTotal | AlienVault OTX |" in md
    assert "[12/90 engines malicious](https://vt/d)" in md


# --- CLI ------------------------------------------------------------------------------


def test_cli_extract_only(tmp_path, capsys):
    alert = tmp_path / "alert.txt"
    alert.write_text("C2 at hxxp://evil[.]example/gate and 185.220.101[.]45", encoding="utf-8")
    assert cli.main(["-f", str(alert), "--extract-only"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == ["url\thttp://evil.example/gate", "ipv4\t185.220.101.45"]


def test_cli_reports_unknown_values(capsys):
    assert cli.main(["definitely not an ioc", "--extract-only"]) == 2
    assert "not a recognised IOC" in capsys.readouterr().err


def test_cli_without_keys_fails_cleanly(capsys):
    assert cli.main(["8.8.8.8", "--providers", "vt", "--no-cache"]) == 2
    err = capsys.readouterr().err
    assert "VT_API_KEY" in err


def test_cli_unknown_provider():
    try:
        cli.main(["8.8.8.8", "--providers", "nope"])
    except SystemExit as exc:
        assert "unknown provider" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected SystemExit")


def test_dotenv_loader(tmp_path, monkeypatch):
    fake_env = {"OTX_API_KEY": "already-set"}
    monkeypatch.setattr(cli.os, "environ", fake_env)
    env = tmp_path / ".env"
    env.write_text("# comment\nexport VT_API_KEY='abc'\nOTX_API_KEY=xyz\n", encoding="utf-8")
    cli.load_dotenv(env)

    assert fake_env["VT_API_KEY"] == "abc"
    assert fake_env["OTX_API_KEY"] == "already-set", "real environment variables win over .env"
