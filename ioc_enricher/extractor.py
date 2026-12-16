"""Extract, refang and classify indicators of compromise (IOCs).

Works on any free text: SIEM alerts, threat reports, e-mails, log excerpts.
Defanged indicators such as ``hxxps://evil[.]example[.]com`` are refanged first.
"""

from __future__ import annotations

import ipaddress
import re

from .models import IOC, IOCType

# --- refanging ---------------------------------------------------------------

_REFANG_RULES = [
    (re.compile(r"\bhxxp(s?)\b", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
    (re.compile(r"\[\s*:\s*//\s*\]"), "://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]


def refang(text: str) -> str:
    """Turn defanged indicators (``hxxp://evil[.]com``) back into their original form."""
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


# --- patterns ----------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
_HASH_RE = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:.])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![\w:])")
_DOMAIN_BODY = (
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})"
)
_DOMAIN_RE = re.compile(rf"(?<![\w.@-]){_DOMAIN_BODY}(?![\w-]|\.[A-Za-z0-9])")
_DOMAIN_FULL_RE = re.compile(rf"{_DOMAIN_BODY}\.?")
_HEX_RE = re.compile(r"[A-Fa-f0-9]+")
_URL_FULL_RE = re.compile(r"(?:https?|ftp)://\S+", re.IGNORECASE)

_HASH_TYPES = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
# "version 2.4.1.0", "build 10.0.19045.1" look like IPs but are not
_VERSION_CONTEXT = re.compile(r"(?:\bversion|\bver\.?|\bbuild|\brelease|\bv)\s*[:=]?\s*$", re.IGNORECASE)

# "Domains" that are almost always file names in real-world text (invoice.pdf, payload.exe ...).
_FILE_EXTENSIONS = frozenset({
    "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "scr",
    "msi", "lnk", "jar", "py", "sh", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm",
    "pdf", "rtf", "txt", "csv", "log", "json", "xml", "yml", "yaml", "ini", "cfg", "conf", "md", "htm",
    "html", "php", "asp", "aspx", "jsp", "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico", "zip", "rar",
    "7z", "gz", "tar", "iso", "img", "vhd", "tmp", "dat", "bin", "eml", "msg",
})


# --- helpers -----------------------------------------------------------------


def _mask(pattern: re.Pattern[str], text: str) -> tuple[list[re.Match[str]], str]:
    """Return all matches and the text with those matches blanked out.

    Blanking prevents the same characters from being re-detected as a
    different IOC type (e.g. the host part of a URL as a separate domain).
    """
    matches = list(pattern.finditer(text))
    return matches, pattern.sub(lambda m: " " * len(m.group()), text)


def _clean_url(url: str) -> str:
    """Strip trailing punctuation that is part of the sentence, not the URL."""
    while url and url[-1] in ".,;:!?'\")]>":
        if url[-1] == ")" and url.count("(") >= url.count(")"):
            break
        if url[-1] == "]" and url.count("[") >= url.count("]"):
            break
        url = url[:-1]
    scheme_sep = url.find("://")
    return url if scheme_sep != -1 and len(url) > scheme_sep + 3 else ""


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_routable(ioc: IOC) -> bool:
    """True for public IP addresses. Private, loopback, reserved etc. are not worth a lookup."""
    if not ioc.type.is_ip:
        return True
    ip = _ip(ioc.value)
    return bool(ip and ip.is_global)


# --- public API --------------------------------------------------------------


def parse_ioc(value: str) -> IOC | None:
    """Classify a single, explicitly supplied indicator. Returns ``None`` if unrecognised."""
    v = refang(value.strip()).strip()
    if not v:
        return None
    if _URL_FULL_RE.fullmatch(v):
        return IOC(v, IOCType.URL)
    ip = _ip(v)
    if ip is not None:
        return IOC(str(ip), IOCType.IPV4 if ip.version == 4 else IOCType.IPV6)
    if _HEX_RE.fullmatch(v) and len(v) in _HASH_TYPES:
        return IOC(v.lower(), _HASH_TYPES[len(v)])
    if _DOMAIN_FULL_RE.fullmatch(v):
        return IOC(v.lower().rstrip("."), IOCType.DOMAIN)
    return None


def extract_iocs(text: str) -> list[IOC]:
    """Find every IOC in free text. Results are de-duplicated and grouped by type."""
    text = refang(text)
    found: dict[tuple[IOCType, str], IOC] = {}

    def add(value: str, ioc_type: IOCType) -> None:
        found.setdefault((ioc_type, value), IOC(value, ioc_type))

    urls, text = _mask(_URL_RE, text)
    for match in urls:
        url = _clean_url(match.group())
        if url:
            add(url, IOCType.URL)

    # E-mail addresses are not enriched, but their domains must not leak out as bare domains.
    _, text = _mask(_EMAIL_RE, text)

    hashes, text = _mask(_HASH_RE, text)
    for match in hashes:
        add(match.group().lower(), _HASH_TYPES[len(match.group())])

    ipv4s, text = _mask(_IPV4_RE, text)
    for match in ipv4s:
        ip = _ip(match.group())
        if ip is not None and not _VERSION_CONTEXT.search(text[max(0, match.start() - 12):match.start()]):
            add(str(ip), IOCType.IPV4)

    ipv6s, text = _mask(_IPV6_RE, text)
    for match in ipv6s:
        ip = _ip(match.group())
        if ip is not None and ip.version == 6:
            add(str(ip), IOCType.IPV6)

    for match in _DOMAIN_RE.finditer(text):
        domain = match.group().lower().rstrip(".")
        if domain.rsplit(".", 1)[-1] not in _FILE_EXTENSIONS:
            add(domain, IOCType.DOMAIN)

    return list(found.values())
