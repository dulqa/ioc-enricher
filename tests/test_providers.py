import pytest
import requests

from ioc_enricher.models import IOC, IOCType, Verdict
from ioc_enricher.providers import OTX, AbuseIPDB, ShodanInternetDB, VirusTotal
from ioc_enricher.providers.virustotal import vt_url_id

IP = IOC("203.0.113.10", IOCType.IPV4)
SHA256 = IOC("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", IOCType.SHA256)


def vt_payload(malicious=0, suspicious=0, harmless=60, undetected=10, **attrs):
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected}
    return {"data": {"id": "x", "attributes": {"last_analysis_stats": stats, **attrs}}}


# --- VirusTotal ----------------------------------------------------------------


@pytest.mark.parametrize(
    "malicious, suspicious, expected",
    [(0, 0, Verdict.CLEAN), (1, 0, Verdict.SUSPICIOUS), (0, 2, Verdict.SUSPICIOUS), (3, 0, Verdict.MALICIOUS)],
)
def test_virustotal_verdicts(fake_session, malicious, suspicious, expected):
    session = fake_session(payload=vt_payload(malicious, suspicious, country="NL", as_owner="Example AS"))
    result = VirusTotal(api_key="k", session=session, min_interval=0).lookup(IP)

    assert result.verdict is expected
    assert result.details["country"] == "NL"
    url, kwargs = session.calls[0]
    assert url.endswith("/ip_addresses/203.0.113.10")
    assert kwargs["headers"] == {"x-apikey": "k"}


def test_virustotal_file_details(fake_session):
    payload = vt_payload(
        malicious=60,
        meaningful_name="eicar.com",
        popular_threat_classification={"suggested_threat_label": "eicar/test"},
    )
    result = VirusTotal(api_key="k", session=fake_session(payload=payload), min_interval=0).lookup(SHA256)
    assert result.verdict is Verdict.MALICIOUS
    assert result.summary == "60/130 engines malicious"
    assert result.details["threat_label"] == "eicar/test"
    assert result.link.endswith(f"/gui/file/{SHA256.value}")


def test_virustotal_url_id():
    # Documented example: unpadded URL-safe base64 of the URL.
    assert vt_url_id("http://www.example.com/") == "aHR0cDovL3d3dy5leGFtcGxlLmNvbS8"


def test_virustotal_not_found_is_not_an_error(fake_session):
    result = VirusTotal(api_key="k", session=fake_session(404), min_interval=0).lookup(SHA256)
    assert result.ok
    assert result.verdict is Verdict.UNKNOWN
    assert "not found" in result.summary


@pytest.mark.parametrize("status, text", [(401, "API key"), (429, "rate limit"), (500, "HTTP 500")])
def test_http_errors_are_reported(fake_session, status, text):
    result = VirusTotal(api_key="k", session=fake_session(status), min_interval=0).lookup(IP)
    assert not result.ok
    assert text in result.error


def test_network_errors_never_raise(fake_session):
    session = fake_session(exc=requests.ConnectionError("boom"))
    result = VirusTotal(api_key="k", session=session, min_interval=0).lookup(IP)
    assert not result.ok
    assert "ConnectionError" in result.error


def test_malformed_json_is_reported(fake_session):
    result = VirusTotal(api_key="k", session=fake_session(payload={"unexpected": 1}), min_interval=0).lookup(IP)
    assert not result.ok


def test_provider_requires_key():
    assert not VirusTotal().enabled
    assert VirusTotal(api_key="k").enabled
    assert ShodanInternetDB().enabled  # key-less


def test_provider_reads_key_from_env(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "from-env")
    assert VirusTotal().api_key == "from-env"


def test_unsupported_type_raises():
    with pytest.raises(ValueError):
        ShodanInternetDB().lookup(SHA256)


# --- AbuseIPDB -------------------------------------------------------------------


@pytest.mark.parametrize(
    "score, whitelisted, expected",
    [(0, False, Verdict.CLEAN), (30, False, Verdict.SUSPICIOUS), (100, False, Verdict.MALICIOUS),
     (100, True, Verdict.CLEAN)],
)
def test_abuseipdb(fake_session, score, whitelisted, expected):
    payload = {"data": {"abuseConfidenceScore": score, "totalReports": 12, "countryCode": "RU",
                        "isWhitelisted": whitelisted, "isTor": True}}
    session = fake_session(payload=payload)
    result = AbuseIPDB(api_key="k", session=session, min_interval=0).lookup(IP)

    assert result.verdict is expected
    assert f"confidence {score}%" in result.summary
    assert "Tor" in result.summary
    _, kwargs = session.calls[0]
    assert kwargs["params"]["ipAddress"] == IP.value
    assert kwargs["headers"]["Key"] == "k"


# --- OTX ----------------------------------------------------------------------------


def test_otx_pulses_make_ioc_suspicious(fake_session):
    payload = {"pulse_info": {"count": 2, "pulses": [
        {"name": "Emotet C2", "tags": ["emotet", "c2"], "malware_families": [{"display_name": "Emotet"}]},
        {"name": "Botnet list", "tags": ["botnet"], "malware_families": []},
    ]}}
    session = fake_session(payload=payload)
    result = OTX(api_key="k", session=session, min_interval=0).lookup(SHA256)

    assert result.verdict is Verdict.SUSPICIOUS
    assert result.details["malware_families"] == ["Emotet"]
    assert result.details["tags"] == ["botnet", "c2", "emotet"]
    assert "/indicators/file/" in session.calls[0][0]


def test_otx_uses_hostname_section_for_subdomains(fake_session):
    cases = {
        "example.com": "/indicators/domain/example.com/general",
        "example.co.uk": "/indicators/domain/example.co.uk/general",
        "cdn.evil.example.net": "/indicators/hostname/cdn.evil.example.net/general",
    }
    for domain, path in cases.items():
        session = fake_session(payload={"pulse_info": {"count": 0, "pulses": []}})
        result = OTX(api_key="k", session=session, min_interval=0).lookup(IOC(domain, IOCType.DOMAIN))
        assert session.calls[0][0].endswith(path), domain
        assert result.link.split("/indicator/")[1].split("/")[0] == path.split("/")[2]


def test_otx_whitelisted(fake_session):
    payload = {"pulse_info": {"count": 50, "pulses": []}, "validation": [{"source": "alexa"}]}
    result = OTX(api_key="k", session=fake_session(payload=payload), min_interval=0).lookup(IP)
    assert result.verdict is Verdict.CLEAN
    assert "whitelisted" in result.summary


# --- Shodan InternetDB -------------------------------------------------------------


def test_shodan_internetdb(fake_session):
    payload = {"ip": IP.value, "ports": [22, 80, 443], "tags": ["compromised"], "vulns": ["CVE-2021-44228"],
               "hostnames": ["host.example"], "cpes": []}
    result = ShodanInternetDB(session=fake_session(payload=payload), min_interval=0).lookup(IP)
    assert result.verdict is Verdict.SUSPICIOUS
    assert "ports 22,80,443" in result.summary
    assert "1 CVEs" in result.summary


def test_shodan_benign_exposure_is_informational(fake_session):
    payload = {"ports": [53], "tags": ["cloud"], "vulns": [], "hostnames": []}
    result = ShodanInternetDB(session=fake_session(payload=payload), min_interval=0).lookup(IP)
    assert result.verdict is Verdict.UNKNOWN
