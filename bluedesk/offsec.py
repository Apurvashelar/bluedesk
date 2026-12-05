"""OffSec Agent: consent and an allowlist before any connection."""

from __future__ import annotations

from bluedesk.logic import RATE_LIMIT_MESSAGE, ScanReport, allowlisted_host, scan_target, take_scan_slot
from bluedesk.skills.web_baseline import assess as _assess
from bluedesk.skills.web_baseline import format_baseline

NAME = "OffSec Agent"
CONSENT = "I am authorized to test this target"


class OffSec:
    name = NAME

    def card(self, target: str) -> str:
        shown = target or "(none yet)"
        return (
            f"{self.name}: authorized testing only.\n"
            f"Target: {shown}\n"
            "Allowlist: scanme.nmap.org (TCP, TLS, header GET of / only), "
            "kyuto-prod.onrender.com (https://kyuto-prod.onrender.com), and "
            "kyuto.apurvashelar.me (passive recon: ZAP baseline headers, TLS, nuclei exposure paths, "
            "SPF/DMARC email posture; GET/HEAD only, at most 25 requests). "
            "Owner-owned repo: Apurvashelar/kyuto-prod (no socket). "
            "BLUEDESK_JUICE_SHOP is ZAP baseline or nuclei info/low, if installed.\n"
            f"Reply with the target and this sentence: {CONSENT}"
        )

    def run(self, target: str, consent: str) -> ScanReport:
        return scan_target(target, consent)

    def assess(self, host: str) -> str:
        """Passive web baseline for an allowlisted host. Lead must verify consent first."""
        if not allowlisted_host(host):
            return f"{self.name}: refused. {host or '(none)'} is not on the allowlist. No connection was opened."
        if not take_scan_slot():
            return f"{self.name}: refused. {RATE_LIMIT_MESSAGE}"
        try:
            return format_baseline(_assess(host))
        except Exception as exc:
            return f"{self.name}: passive baseline stopped ({exc.__class__.__name__})."

    def report(self, target: str, consent: str) -> str:
        result = self.run(target, consent)
        if result.text:
            return "\n".join([result.text, result.disclaimer])
        lines = [f"{self.name}: {result.status}. {result.summary}", result.disclaimer]
        lines.extend(f"- {line}" for line in result.evidence)
        for finding in result.findings:
            lines.append(
                f"Finding: {finding.type} ({finding.severity}). {finding.description} "
                f"Fix: {finding.suggested_fix}"
            )
        return "\n".join(lines)
