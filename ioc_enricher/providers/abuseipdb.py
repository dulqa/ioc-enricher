"""AbuseIPDB API v2 - https://docs.abuseipdb.com/"""

from __future__ import annotations

from ..models import IOC, IOCType, ProviderResult, Verdict
from .base import Provider

API = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDB(Provider):
    name = "AbuseIPDB"
    key = "abuseipdb"
    env_var = "ABUSEIPDB_API_KEY"
    supported = frozenset({IOCType.IPV4, IOCType.IPV6})
    min_interval = 1.0

    max_age_days = 90
    malicious_score = 75
    suspicious_score = 25

    def _lookup(self, ioc: IOC) -> ProviderResult:
        link = f"https://www.abuseipdb.com/check/{ioc.value}"
        response = self._get(
            API,
            params={"ipAddress": ioc.value, "maxAgeInDays": self.max_age_days},
            headers={"Key": self.api_key, "Accept": "application/json"},
        )
        failure = self._check_status(response, link)
        if failure:
            return failure

        data = response.json()["data"]
        score = int(data.get("abuseConfidenceScore") or 0)
        reports = int(data.get("totalReports") or 0)

        if data.get("isWhitelisted"):
            verdict = Verdict.CLEAN
        elif score >= self.malicious_score:
            verdict = Verdict.MALICIOUS
        elif score >= self.suspicious_score:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.CLEAN

        summary = f"confidence {score}%, {reports} reports in {self.max_age_days}d"
        if data.get("isTor"):
            summary += ", Tor exit node"
        fields = (
            "abuseConfidenceScore",
            "totalReports",
            "countryCode",
            "isp",
            "domain",
            "usageType",
            "isTor",
            "isWhitelisted",
            "lastReportedAt",
        )
        details = {k: data.get(k) for k in fields if data.get(k) is not None}
        return ProviderResult(self.name, verdict, summary, details, link)
