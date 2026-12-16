"""Core data models shared by the extractor, providers and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum, IntEnum
from typing import Any


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"

    @property
    def is_ip(self) -> bool:
        return self in (IOCType.IPV4, IOCType.IPV6)

    @property
    def is_hash(self) -> bool:
        return self in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256)


@dataclass(frozen=True)
class IOC:
    value: str
    type: IOCType

    def __str__(self) -> str:
        return self.value


class Verdict(IntEnum):
    """Ordered by severity so that ``max()`` returns the worst verdict."""

    UNKNOWN = 0
    CLEAN = 1
    SUSPICIOUS = 2
    MALICIOUS = 3


@dataclass
class ProviderResult:
    """What a single threat-intel source said about a single IOC."""

    provider: str
    verdict: Verdict
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    link: str | None = None
    error: str | None = None
    cached: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict.name
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProviderResult:
        data = dict(data)
        data["verdict"] = Verdict[data["verdict"]]
        return cls(**data)


@dataclass
class EnrichmentResult:
    """Aggregated result for one IOC across all providers."""

    ioc: IOC
    verdict: Verdict
    results: list[ProviderResult] = field(default_factory=list)
    note: str | None = None

    def result_for(self, provider: str) -> ProviderResult | None:
        return next((r for r in self.results if r.provider == provider), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc": self.ioc.value,
            "type": self.ioc.type.value,
            "verdict": self.verdict.name,
            "note": self.note,
            "results": [r.to_dict() for r in self.results],
        }
