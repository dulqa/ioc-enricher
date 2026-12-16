"""Shodan InternetDB - free, key-less open ports / CVE / tag lookup. https://internetdb.shodan.io/"""

from __future__ import annotations

from ..models import IOC, IOCType, ProviderResult, Verdict
from .base import Provider

API = "https://internetdb.shodan.io"


class ShodanInternetDB(Provider):
    name = "Shodan InternetDB"
    key = "shodan"
    env_var = None  # no API key required
    supported = frozenset({IOCType.IPV4})
    min_interval = 1.0

    #: Tags that indicate the host itself is likely malicious or compromised.
    suspicious_tags = frozenset({"compromised", "malware", "c2", "doublepulsar"})

    def _lookup(self, ioc: IOC) -> ProviderResult:
        link = f"https://www.shodan.io/host/{ioc.value}"
        response = self._get(f"{API}/{ioc.value}")
        failure = self._check_status(response, link)
        if failure:
            return failure

        data = response.json()
        ports = data.get("ports") or []
        tags = data.get("tags") or []
        vulns = data.get("vulns") or []
        hostnames = data.get("hostnames") or []

        # InternetDB describes exposure, not reputation: it only raises a flag for alarming tags.
        verdict = Verdict.SUSPICIOUS if self.suspicious_tags.intersection(tags) else Verdict.UNKNOWN

        parts = []
        if ports:
            shown = ",".join(str(p) for p in ports[:8])
            parts.append(f"ports {shown}{'...' if len(ports) > 8 else ''}")
        if tags:
            parts.append(f"tags {','.join(tags)}")
        if vulns:
            parts.append(f"{len(vulns)} CVEs")
        if hostnames:
            parts.append(f"host {hostnames[0]}")
        summary = "; ".join(parts) or "no exposed services recorded"

        details = {"ports": ports, "tags": tags, "hostnames": hostnames[:5], "vulns": vulns[:20]}
        return ProviderResult(self.name, verdict, summary, details, link)
