"""Tiny JSON file cache so repeated lookups don't burn API quota."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .models import IOC, ProviderResult

DEFAULT_CACHE_PATH = Path.home() / ".cache" / "ioc-enricher" / "cache.json"


class Cache:
    def __init__(self, path: Path = DEFAULT_CACHE_PATH, ttl_hours: float = 24.0) -> None:
        self.path = Path(path)
        self.ttl = ttl_hours * 3600
        self._data: dict[str, dict[str, Any]] = self._load()
        self._dirty = False

    @staticmethod
    def _key(provider: str, ioc: IOC) -> str:
        return f"{provider}|{ioc.type.value}|{ioc.value}"

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            with self.path.open(encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def get(self, provider: str, ioc: IOC) -> ProviderResult | None:
        entry = self._data.get(self._key(provider, ioc))
        if not entry or time.time() - entry.get("ts", 0) >= self.ttl:
            return None
        try:
            result = ProviderResult.from_dict(entry["result"])
        except (KeyError, TypeError):
            return None
        result.cached = True
        return result

    def set(self, provider: str, ioc: IOC, result: ProviderResult) -> None:
        if not result.ok:
            return  # never cache failures
        payload = result.to_dict()
        payload["cached"] = False
        self._data[self._key(provider, ioc)] = {"ts": time.time(), "result": payload}
        self._dirty = True

    def save(self) -> None:
        if not self._dirty:
            return
        now = time.time()
        self._data = {k: v for k, v in self._data.items() if now - v.get("ts", 0) < self.ttl}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(self._data, fh)
        os.replace(tmp, self.path)
        self._dirty = False
