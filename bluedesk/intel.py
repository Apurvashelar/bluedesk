"""Threat Intel Agent: multi-source IOC enrichment. In-process, read-only lookups, no exploit payloads.

The provider fan-out lives in bluedesk.skills.intel_sources (patterns from IntelOwl,
Cortex analyzers, and msticpy TILookup). BLUEDESK_OFFLINE=1 keeps it local-only.
"""

from __future__ import annotations

import urllib.request  # noqa: F401  (tests patch bluedesk.intel.urllib.request.urlopen)

from bluedesk.skills.intel_sources import (
    NAME,
    configured_providers,
    enrich_lines,
    enrich_one,
    format_intel,
)

_HELP = f"{NAME}: send an npm package@version, PyPI name==version, URL, domain, IP, email, or file hash."


class Intel:
    name = NAME

    def lookup(self, ioc: str) -> str:
        text = (ioc or "").strip()
        if not text:
            return _HELP
        return format_intel(enrich_one(text))

    def enrich_lines(self, iocs: list[str]) -> list[str]:
        return enrich_lines(iocs)

    def providers(self) -> list[str]:
        return configured_providers()
