"""VirusTotal API v3 - https://docs.virustotal.com/reference/overview"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any

from ..models import IOC, IOCType, ProviderResult, Verdict
from .base import Provider

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"


def vt_url_id(url: str) -> str:
    """VirusTotal identifies URLs by their unpadded URL-safe base64 encoding."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotal(Provider):
    name = "VirusTotal"
    key = "vt"
    env_var = "VT_API_KEY"
    supported = frozenset(
        {IOCType.IPV4, IOCType.DOMAIN, IOCType.URL, IOCType.MD5, IOCType.SHA1, IOCType.SHA256}
    )
    min_interval = 15.0  # public API: 4 requests per minute

    #: Number of engines that must flag an IOC before it is called malicious.
    malicious_threshold = 3

    def _endpoints(self, ioc: IOC) -> tuple[str, str]:
        if ioc.type is IOCType.IPV4:
            return f"{API}/ip_addresses/{ioc.value}", f"{GUI}/ip-address/{ioc.value}"
        if ioc.type is IOCType.DOMAIN:
            return f"{API}/domains/{ioc.value}", f"{GUI}/domain/{ioc.value}"
        if ioc.type is IOCType.URL:
            url_id = vt_url_id(ioc.value)
            return f"{API}/urls/{url_id}", f"{GUI}/url/{url_id}"
        return f"{API}/files/{ioc.value}", f"{GUI}/file/{ioc.value}"

    def _lookup(self, ioc: IOC) -> ProviderResult:
        api_url, link = self._endpoints(ioc)
        response = self._get(api_url, headers={"x-apikey": self.api_key})
        failure = self._check_status(response, link)
        if failure:
            return failure

        data = response.json()["data"]
        attrs: dict[str, Any] = data.get("attributes") or {}
        if ioc.type is IOCType.URL and data.get("id"):
            link = f"{GUI}/url/{data['id']}"

        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected"))

        if total == 0:
            verdict, summary = Verdict.UNKNOWN, "no analysis results yet"
        else:
            if malicious >= self.malicious_threshold:
                verdict = Verdict.MALICIOUS
            elif malicious or suspicious:
                verdict = Verdict.SUSPICIOUS
            else:
                verdict = Verdict.CLEAN
            summary = f"{malicious}/{total} engines malicious"
            if suspicious:
                summary += f", {suspicious} suspicious"

        details: dict[str, Any] = {
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": total,
            "reputation": attrs.get("reputation"),
        }
        if attrs.get("tags"):
            details["tags"] = list(attrs["tags"])[:10]
        details.update(self._type_specific(ioc, attrs))
        return ProviderResult(self.name, verdict, summary, details, link)

    @staticmethod
    def _type_specific(ioc: IOC, attrs: dict[str, Any]) -> dict[str, Any]:
        if ioc.type is IOCType.IPV4:
            return {k: attrs.get(k) for k in ("country", "asn", "as_owner") if attrs.get(k) is not None}
        if ioc.type is IOCType.DOMAIN:
            extra: dict[str, Any] = {}
            if attrs.get("registrar"):
                extra["registrar"] = attrs["registrar"]
            if attrs.get("creation_date"):
                created = datetime.fromtimestamp(int(attrs["creation_date"]), tz=timezone.utc)
                extra["created"] = created.date().isoformat()
            if attrs.get("categories"):
                extra["categories"] = sorted(set(attrs["categories"].values()))
            return extra
        if ioc.type.is_hash:
            extra = {k: attrs.get(k) for k in ("meaningful_name", "type_description", "size") if attrs.get(k)}
            label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
            if label:
                extra["threat_label"] = label
            return extra
        return {}
