"""Threat-intelligence providers."""

from .abuseipdb import AbuseIPDB
from .base import Provider
from .otx import OTX
from .shodan_internetdb import ShodanInternetDB
from .virustotal import VirusTotal

#: Registry used by the CLI, keyed by the short provider id.
ALL_PROVIDERS: dict[str, type[Provider]] = {
    cls.key: cls for cls in (VirusTotal, AbuseIPDB, OTX, ShodanInternetDB)
}

__all__ = ["ALL_PROVIDERS", "AbuseIPDB", "OTX", "Provider", "ShodanInternetDB", "VirusTotal"]
