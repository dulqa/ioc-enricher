"""Base class for threat-intelligence providers."""

from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod
from typing import Any, ClassVar

import requests

from .. import __version__
from ..models import IOC, IOCType, ProviderResult, Verdict

USER_AGENT = f"ioc-enricher/{__version__} (+https://github.com/dulqa/ioc-enricher)"


class Provider(ABC):
    """A threat-intel source. Subclasses implement :meth:`_lookup` for one IOC."""

    #: Human readable name, used in reports.
    name: ClassVar[str]
    #: Short id used on the command line (``--providers vt,otx``).
    key: ClassVar[str]
    #: Environment variable holding the API key, ``None`` if no key is required.
    env_var: ClassVar[str | None] = None
    #: IOC types this provider can look up.
    supported: ClassVar[frozenset[IOCType]] = frozenset()
    #: Minimum seconds between two requests (client-side rate limiting).
    min_interval: ClassVar[float] = 0.0

    def __init__(
        self,
        api_key: str | None = None,
        session: Any = None,
        timeout: float = 15.0,
        min_interval: float | None = None,
    ) -> None:
        if api_key is None and self.env_var:
            api_key = os.environ.get(self.env_var) or None
        self.api_key = api_key
        self.session = session if session is not None else requests.Session()
        self.session.headers.setdefault("User-Agent", USER_AGENT)
        self.timeout = timeout
        self.interval = self.min_interval if min_interval is None else min_interval
        self._last_call: float | None = None

    # -- public -----------------------------------------------------------------

    @property
    def enabled(self) -> bool:
        return self.env_var is None or bool(self.api_key)

    def supports(self, ioc: IOC) -> bool:
        return ioc.type in self.supported

    def lookup(self, ioc: IOC) -> ProviderResult:
        """Query the provider. Never raises for network/API problems: returns an error result instead."""
        if not self.supports(ioc):
            raise ValueError(f"{self.name} does not support {ioc.type.value} indicators")
        try:
            self._throttle()
            return self._lookup(ioc)
        except requests.RequestException as exc:
            return self._error(f"request failed: {exc.__class__.__name__}")
        except (ValueError, KeyError, TypeError) as exc:
            return self._error(f"unexpected API response: {exc}")

    # -- helpers for subclasses -------------------------------------------------

    @abstractmethod
    def _lookup(self, ioc: IOC) -> ProviderResult: ...

    def _get(self, url: str, **kwargs: Any) -> Any:
        return self.session.get(url, timeout=self.timeout, **kwargs)

    def _error(self, message: str, link: str | None = None) -> ProviderResult:
        return ProviderResult(self.name, Verdict.UNKNOWN, "lookup failed", link=link, error=message)

    def _check_status(self, response: Any, link: str | None = None) -> ProviderResult | None:
        """Translate non-200 responses into results. Returns ``None`` when the response is usable."""
        status = response.status_code
        if status == 200:
            return None
        if status == 404:
            return ProviderResult(self.name, Verdict.UNKNOWN, "not found in dataset", link=link)
        if status in (401, 403):
            return self._error("authentication failed - check the API key", link)
        if status == 429:
            return self._error("rate limit exceeded - try again later or lower the request rate", link)
        return self._error(f"HTTP {status}", link)

    def _throttle(self) -> None:
        if self.interval <= 0:
            return
        now = time.monotonic()
        if self._last_call is not None:
            wait = self._last_call + self.interval - now
            if wait > 0:
                time.sleep(wait)
        self._last_call = time.monotonic()
