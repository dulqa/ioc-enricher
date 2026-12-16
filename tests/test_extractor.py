import pytest

from ioc_enricher.extractor import extract_iocs, is_routable, parse_ioc, refang
from ioc_enricher.models import IOC, IOCType

EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
EICAR_SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@pytest.mark.parametrize(
    "defanged, expected",
    [
        ("hxxps://evil[.]example[.]com/a", "https://evil.example.com/a"),
        ("hXXp://1.2.3[.]4/x", "http://1.2.3.4/x"),
        ("evil(.)example(.)com", "evil.example.com"),
        ("evil[dot]example[dot]com", "evil.example.com"),
        ("user[@]example[.]com", "user@example.com"),
        ("hxxp[://]bad.example", "http://bad.example"),
    ],
)
def test_refang(defanged, expected):
    assert refang(defanged) == expected


@pytest.mark.parametrize(
    "value, expected_type, expected_value",
    [
        ("8.8.8.8", IOCType.IPV4, "8.8.8.8"),
        ("2001:4860:4860:0000:0000:0000:0000:8888", IOCType.IPV6, "2001:4860:4860::8888"),
        ("Example.COM", IOCType.DOMAIN, "example.com"),
        ("evil[.]example[.]org", IOCType.DOMAIN, "evil.example.org"),
        ("hxxps://evil[.]example/login?x=1", IOCType.URL, "https://evil.example/login?x=1"),
        (EICAR_MD5.upper(), IOCType.MD5, EICAR_MD5),
        (EICAR_SHA1, IOCType.SHA1, EICAR_SHA1),
        (EICAR_SHA256, IOCType.SHA256, EICAR_SHA256),
    ],
)
def test_parse_ioc(value, expected_type, expected_value):
    assert parse_ioc(value) == IOC(expected_value, expected_type)


@pytest.mark.parametrize("value", ["", "   ", "not an ioc", "999.1.1.1", "abc123", "hello world.com"])
def test_parse_ioc_rejects_garbage(value):
    assert parse_ioc(value) is None


def test_extract_from_alert_text():
    text = f"""
    ALERT: Beaconing from 10.0.0.15 to 185.220.101[.]45 over 443.
    Callback URL hxxps://cdn-update[.]example[.]net/gate.php?id=42, payload dropped as invoice.pdf.exe
    MD5 {EICAR_MD5} / SHA256 {EICAR_SHA256}
    Reported by soc@example.org, see also badsite.example.ru.
    IPv6 C2: 2001:db8::dead:beef  time 10:15:30
    """
    found = {(i.type, i.value) for i in extract_iocs(text)}

    assert (IOCType.URL, "https://cdn-update.example.net/gate.php?id=42") in found
    assert (IOCType.IPV4, "185.220.101.45") in found
    assert (IOCType.IPV4, "10.0.0.15") in found  # extracted; the enricher decides to skip it
    assert (IOCType.MD5, EICAR_MD5) in found
    assert (IOCType.SHA256, EICAR_SHA256) in found
    assert (IOCType.DOMAIN, "badsite.example.ru") in found
    assert (IOCType.IPV6, "2001:db8::dead:beef") in found

    values = {v for _, v in found}
    assert "cdn-update.example.net" not in values, "URL host must not be duplicated as a domain"
    assert "example.org" not in values, "e-mail domains must not leak out as domains"
    assert "invoice.pdf.exe" not in values, "file names are not domains"
    assert not any(":" in v and "10:15" in v for v in values), "timestamps are not IPv6"


def test_extract_ignores_noise_that_looks_like_iocs():
    text = (
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe MAC 00:1A:2B:3C:4D:5E at 10:15:30, "
        "std::string, agent version 2.4.1.0, build 10.0.19045.1, v1.2.3.4, leading zeros 010.001.001.001"
    )
    assert extract_iocs(text) == []


def test_version_filter_keeps_real_ips():
    found = [i.value for i in extract_iocs("server 2.4.1.0 contacted, version 1.1.1.1 of the agent")]
    assert found == ["2.4.1.0"]


def test_extract_strips_sentence_punctuation_and_dedupes():
    text = "Visit http://bad.example/path. Again: (http://bad.example/path), and http://bad.example/path!"
    urls = [i.value for i in extract_iocs(text) if i.type is IOCType.URL]
    assert urls == ["http://bad.example/path"]


def test_extract_keeps_balanced_parentheses_in_url():
    urls = [i.value for i in extract_iocs("see https://en.example.org/wiki/Foo_(bar)") if i.type is IOCType.URL]
    assert urls == ["https://en.example.org/wiki/Foo_(bar)"]


@pytest.mark.parametrize(
    "ioc, routable",
    [
        (IOC("8.8.8.8", IOCType.IPV4), True),
        (IOC("10.1.2.3", IOCType.IPV4), False),
        (IOC("192.168.1.1", IOCType.IPV4), False),
        (IOC("127.0.0.1", IOCType.IPV4), False),
        (IOC("fe80::1", IOCType.IPV6), False),
        (IOC("example.com", IOCType.DOMAIN), True),
    ],
)
def test_is_routable(ioc, routable):
    assert is_routable(ioc) is routable
