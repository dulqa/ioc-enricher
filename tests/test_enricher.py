from __future__ import annotations

import json

from ioc_enricher.cache import Cache
from ioc_enricher.enricher import Enricher, aggregate
from ioc_enricher.models import IOC, IOCType, ProviderResult, Verdict
from ioc_enricher.providers.base import Provider


class StubProvider(Provider):
    key = "stub"
    env_var = None
    supported = frozenset({IOCType.IPV4, IOCType.DOMAIN})

    def __init__(self, name: str, verdict: Verdict, error: str | None = None) -> None:
        super().__init__(session=_DummySession(), min_interval=0)
        self.name = name
        self._verdict = verdict
        self._error_msg = error
        self.calls = 0

    def _lookup(self, ioc):
        self.calls += 1
        return ProviderResult(self.name, self._verdict, "stub", error=self._error_msg)


class _DummySession:
    headers: dict = {}


GOOGLE_DNS = IOC("8.8.8.8", IOCType.IPV4)


def test_aggregate_takes_worst_successful_verdict():
    results = [
        ProviderResult("a", Verdict.CLEAN, ""),
        ProviderResult("b", Verdict.SUSPICIOUS, ""),
        ProviderResult("c", Verdict.MALICIOUS, "", error="failed"),  # errors are ignored
    ]
    assert aggregate(results) is Verdict.SUSPICIOUS
    assert aggregate([]) is Verdict.UNKNOWN


def test_private_ip_is_skipped():
    provider = StubProvider("a", Verdict.MALICIOUS)
    result = Enricher([provider]).enrich(IOC("192.168.1.10", IOCType.IPV4))
    assert result.verdict is Verdict.UNKNOWN
    assert "private" in result.note
    assert provider.calls == 0


def test_unsupported_type_gets_a_note():
    result = Enricher([StubProvider("a", Verdict.CLEAN)]).enrich(IOC("a" * 64, IOCType.SHA256))
    assert result.results == []
    assert "no enabled provider supports sha256" in result.note


def test_enrich_combines_providers():
    providers = [StubProvider("a", Verdict.CLEAN), StubProvider("b", Verdict.MALICIOUS)]
    result = Enricher(providers).enrich(GOOGLE_DNS)
    assert result.verdict is Verdict.MALICIOUS
    assert [r.provider for r in result.results] == ["a", "b"]


def test_cache_prevents_repeat_lookups(tmp_path):
    cache_file = tmp_path / "cache.json"
    provider = StubProvider("a", Verdict.SUSPICIOUS)

    cache = Cache(cache_file)
    first = Enricher([provider], cache).enrich(GOOGLE_DNS)
    cache.save()
    assert provider.calls == 1

    second = Enricher([provider], Cache(cache_file)).enrich(GOOGLE_DNS)
    assert provider.calls == 1, "result must come from the cache"
    assert second.results[0].cached
    assert second.verdict is first.verdict
    assert json.loads(cache_file.read_text())  # valid JSON on disk


def test_failures_are_not_cached(tmp_path):
    cache_file = tmp_path / "cache.json"
    provider = StubProvider("a", Verdict.UNKNOWN, error="timeout")
    cache = Cache(cache_file)
    Enricher([provider], cache).enrich(GOOGLE_DNS)
    cache.save()
    Enricher([provider], Cache(cache_file)).enrich(GOOGLE_DNS)
    assert provider.calls == 2


def test_expired_cache_entries_are_ignored(tmp_path):
    cache_file = tmp_path / "cache.json"
    provider = StubProvider("a", Verdict.CLEAN)
    cache = Cache(cache_file, ttl_hours=0)
    Enricher([provider], cache).enrich(GOOGLE_DNS)
    Enricher([provider], cache).enrich(GOOGLE_DNS)
    assert provider.calls == 2
