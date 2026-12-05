"""Threat Intel Agent: multi-source IOC enrichment. In-process, read-only lookups, no exploit payloads.

The provider fan-out lives in bluedesk.skills.intel_sources (patterns from IntelOwl,
Cortex analyzers, and msticpy TILookup). BLUEDESK_OFFLINE=1 keeps it local-only.
"""

from __future__ import annotations

import urllib.request  # noqa: F401  (tests patch bluedesk.intel.urllib.request.urlopen)

from bluedesk.skills.intel_bulk import enrich_text, extract_indicators
from bluedesk.skills.intel_sources import (
    NAME,
    classify_ioc,
    configured_providers,
    enrich_lines,
    enrich_one,
    format_intel,
)

_HELP = (f"{NAME}: send an npm package@version, PyPI name==version, URL, domain, IP, email, file hash or CVE id "
         "(for example CVE-2024-3400). Paste a log excerpt or alert to triage every indicator in it at once.")


class Intel:
    name = NAME

    def lookup(self, ioc: str) -> str:
        text = (ioc or "").strip()
        if not text:
            return _HELP
        if classify_ioc(text)[0] == "unknown":
            # A sentence, log excerpt or alert: one indicator gets the full report, several get the triage table.
            found, _noise = extract_indicators(text)
            if len(found) == 1:
                return format_intel(enrich_one(found[0]))
            if len(found) > 1:
                return enrich_text(text)
        return format_intel(enrich_one(text))

    def triage(self, text: str, limit: int = 8) -> str:
        return enrich_text(text, limit)

    def enrich_lines(self, iocs: list[str]) -> list[str]:
        return enrich_lines(iocs)

    def providers(self) -> list[str]:
        return configured_providers()
