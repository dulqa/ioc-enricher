"""AlienVault OTX DirectConnect API - https://otx.alienvault.com/api"""

from __future__ import annotations

from ..models import IOC, IOCType, ProviderResult, Verdict
from .base import Provider

API = "https://otx.alienvault.com/api/v1/indicators"

_API_SECTION = {
    IOCType.IPV4: "IPv4",
    IOCType.IPV6: "IPv6",
    IOCType.DOMAIN: "domain",
    IOCType.MD5: "file",
    IOCType.SHA1: "file",
    IOCType.SHA256: "file",
}
_GUI_SECTION = {
    IOCType.IPV4: "ip",
    IOCType.IPV6: "ip",
    IOCType.DOMAIN: "domain",
    IOCType.MD5: "file",
    IOCType.SHA1: "file",
    IOCType.SHA256: "file",
}


_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "ac", "gov", "edu"})


class OTX(Provider):
    name = "AlienVault OTX"
    key = "otx"
    env_var = "OTX_API_KEY"
    supported = frozenset(_API_SECTION)
    min_interval = 0.5

    @staticmethod
    def _sections(ioc: IOC) -> tuple[str, str]:
        """OTX separates registered domains from hostnames (sub.example.com). Without a public-suffix
        list we treat 3+ labels as a hostname, except for common two-part suffixes like co.uk."""
        if ioc.type is IOCType.DOMAIN:
            labels = ioc.value.split(".")
            two_part_suffix = len(labels) == 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL
            if len(labels) >= 3 and not two_part_suffix:
                return "hostname", "hostname"
        return _API_SECTION[ioc.type], _GUI_SECTION[ioc.type]

    def _lookup(self, ioc: IOC) -> ProviderResult:
        api_section, gui_section = self._sections(ioc)
        link = f"https://otx.alienvault.com/indicator/{gui_section}/{ioc.value}"
        response = self._get(
            f"{API}/{api_section}/{ioc.value}/general",
            headers={"X-OTX-API-KEY": self.api_key},
        )
        failure = self._check_status(response, link)
        if failure:
            return failure

        data = response.json()
        pulse_info = data.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        count = int(pulse_info.get("count") or len(pulses))
        validation = data.get("validation") or []

        if validation:
            # OTX marks well-known benign indicators (Alexa top sites, major DNS resolvers ...).
            sources = sorted({str(v.get("source") or v.get("name")) for v in validation})
            verdict, summary = Verdict.CLEAN, f"whitelisted by OTX ({', '.join(sources)})"
        elif count:
            verdict, summary = Verdict.SUSPICIOUS, f"seen in {count} pulse(s)"
        else:
            verdict, summary = Verdict.CLEAN, "not referenced in any pulse"

        tags = sorted({tag for p in pulses for tag in (p.get("tags") or [])})
        families = sorted(
            {
                (f.get("display_name") if isinstance(f, dict) else str(f))
                for p in pulses
                for f in (p.get("malware_families") or [])
            }
            - {None}
        )
        details = {
            "pulse_count": count,
            "pulses": [p.get("name") for p in pulses[:5]],
            "tags": tags[:15],
        }
        if families:
            details["malware_families"] = families[:10]
        return ProviderResult(self.name, verdict, summary, details, link)
