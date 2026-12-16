from __future__ import annotations

from typing import Any

import pytest


class FakeResponse:
    def __init__(self, status_code: int = 200, payload: Any = None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("response has no JSON body")
        return self._payload


class FakeSession:
    """Stands in for requests.Session: records calls and returns canned responses."""

    def __init__(self, response: Any) -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.headers: dict[str, str] = {}

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((url, kwargs))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


@pytest.fixture
def fake_session():
    def factory(status_code: int = 200, payload: Any = None, exc: Exception | None = None) -> FakeSession:
        return FakeSession(exc if exc is not None else FakeResponse(status_code, payload))

    return factory


@pytest.fixture(autouse=True)
def _no_real_keys(monkeypatch):
    for var in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY"):
        monkeypatch.delenv(var, raising=False)
