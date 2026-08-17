"""
Reputation Provider Architecture
==================================
Abstract interface for optional external reputation lookups.

The core application works without any external API keys.
When providers are not configured, results display "Not Configured."

Provider implementations should subclass ReputationProvider and implement:
  - lookup_domain(domain) → dict
  - normalize_result(raw) → ReputationResult

API keys are read from environment variables only.
Never commit actual keys.

See .env.example for the list of supported environment variable names.
"""

from __future__ import annotations

import json
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass
class ReputationResult:
    """Normalized result from a reputation provider lookup."""
    provider:    str
    domain:      str
    available:   bool              = False
    configured:  bool              = False
    result:      Optional[str]     = None        # e.g. "Clean", "Malicious", "Suspicious"
    score:       Optional[int]     = None        # 0–100 if provider gives a score
    categories:  list[str]         = field(default_factory=list)
    source_url:  Optional[str]     = None
    queried_at:  str               = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    raw:         dict              = field(default_factory=dict)
    error:       Optional[str]     = None
    note:        str               = ""          # e.g. "External result; not used in risk scoring"


class ReputationProvider(ABC):
    """Abstract base class for all reputation providers."""

    name: str = "unknown"

    def is_configured(self) -> bool:
        """Return True if the required environment variable(s) are set."""
        return False

    @abstractmethod
    def lookup_domain(self, domain: str) -> ReputationResult:
        """
        Perform reputation lookup for domain.
        Must handle rate limits, timeouts, and missing results gracefully.
        """
        ...

    def normalize_result(self, raw: dict) -> ReputationResult:
        """Convert provider-specific raw response to a ReputationResult."""
        return ReputationResult(
            provider=self.name,
            domain="",
            available=False,
            configured=self.is_configured(),
            raw=raw,
        )


class NotConfiguredProvider(ReputationProvider):
    """
    Placeholder provider returned when no keys are configured.
    Always returns "Not Configured" — never fabricates results.
    """
    name = "None"

    def is_configured(self) -> bool:
        return False

    def lookup_domain(self, domain: str) -> ReputationResult:
        return ReputationResult(
            provider=self.name,
            domain=domain,
            available=False,
            configured=False,
            result=None,
            note="No reputation provider configured. Set API keys in .env to enable.",
        )

    def normalize_result(self, raw: dict) -> ReputationResult:
        return self.lookup_domain("")


# ---------------------------------------------------------------------------
# Simple in-memory + SQLite cache helper
# ---------------------------------------------------------------------------

class ReputationCache:
    """
    Simple TTL cache for reputation results backed by the database.
    Falls back to in-memory if DB is not available.
    """
    TTL_SECONDS = 3600 * 24  # 24 hours

    def __init__(self) -> None:
        self._mem: dict[str, tuple[float, ReputationResult]] = {}

    def get(self, provider: str, domain: str) -> Optional[ReputationResult]:
        key = f"{provider}:{domain}"
        if key in self._mem:
            ts, result = self._mem[key]
            if time.time() - ts < self.TTL_SECONDS:
                return result
        return None

    def set(self, provider: str, domain: str, result: ReputationResult) -> None:
        key = f"{provider}:{domain}"
        self._mem[key] = (time.time(), result)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_cache = ReputationCache()


def get_provider() -> ReputationProvider:
    """
    Return the configured reputation provider, or NotConfiguredProvider.

    To add a new provider:
    1. Subclass ReputationProvider
    2. Set the relevant env var name in .env.example
    3. Add detection logic here (check os.environ)
    """
    # Future: check for VIRUSTOTAL_API_KEY, URLVOID_API_KEY, etc.
    # For now, no providers are implemented (env vars intentionally absent)
    return NotConfiguredProvider()


def lookup_reputation(domain: str) -> ReputationResult:
    """
    Perform a cached reputation lookup using the configured provider.

    Returns NotConfiguredProvider result if no API keys are set.
    Result is clearly labeled with provider name and timestamp.
    """
    provider = get_provider()
    cached = _cache.get(provider.name, domain)
    if cached:
        return cached

    result = provider.lookup_domain(domain)
    _cache.set(provider.name, domain, result)
    return result
