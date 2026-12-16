"""Run IOCs through every applicable provider and aggregate a verdict."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from .cache import Cache
from .extractor import is_routable
from .models import IOC, EnrichmentResult, ProviderResult, Verdict
from .providers import Provider


def aggregate(results: Iterable[ProviderResult]) -> Verdict:
    """The overall verdict is the most severe verdict of any provider that answered successfully."""
    return max((r.verdict for r in results if r.ok), default=Verdict.UNKNOWN)


class Enricher:
    def __init__(self, providers: Sequence[Provider], cache: Cache | None = None) -> None:
        self.providers = list(providers)
        self.cache = cache

    def enrich(self, ioc: IOC) -> EnrichmentResult:
        if not is_routable(ioc):
            return EnrichmentResult(ioc, Verdict.UNKNOWN, note="skipped: private/reserved IP address")

        results: list[ProviderResult] = []
        for provider in self.providers:
            if not provider.supports(ioc):
                continue
            result = self.cache.get(provider.name, ioc) if self.cache else None
            if result is None:
                result = provider.lookup(ioc)
                if self.cache:
                    self.cache.set(provider.name, ioc, result)
            results.append(result)

        note = None if results else f"skipped: no enabled provider supports {ioc.type.value}"
        return EnrichmentResult(ioc, aggregate(results), results, note)

    def enrich_all(self, iocs: Iterable[IOC]) -> list[EnrichmentResult]:
        return [self.enrich(ioc) for ioc in iocs]
