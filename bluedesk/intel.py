"""Threat Intel Agent: one IOC lookup. In-process, no exploit payloads."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from bluedesk.logic import _ADVISORIES, _LOCAL_MALICIOUS_URLS, _STAGER_HOSTS

NAME = "Threat Intel Agent"
_PKG = re.compile(r"^(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@([0-9][A-Za-z0-9.+-]*)$")
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SHA256 = re.compile(r"^[A-Fa-f0-9]{64}$")


class Intel:
    name = NAME

    def lookup(self, ioc: str) -> str:
        text = (ioc or "").strip()
        if not text:
            return f"{NAME}: send an npm package@version, URL, domain, IPv4, or sha256."
        package = _PKG.match(text)
        if package:
            return _npm(package.group(1), package.group(2))
        return _indicator(text)


def _npm(name: str, version: str) -> str:
    shown = f"{name}@{version}"
    queried = _osv(name, version)
    if queried is None:
        row = _ADVISORIES.get((name, version))
        ids = list(row[0]) if row else []
        source = "local"
    else:
        ids, _summary = queried
        source = "osv"
    summary = queried[1] if queried else ""
    verdict = "known-bad" if ids else "no match"
    lines = [f"{NAME}: {shown}", f"verdict: {verdict}"]
    if ids:
        lines.append("ids: " + ", ".join(ids))
    if summary:
        lines.append("summary: " + summary)
    lines.append(f"source: {source}")
    return "\n".join(lines)


def _osv(name: str, version: str) -> tuple[list[str], str] | None:
    if os.environ.get("BLUEDESK_OFFLINE") == "1":
        return None
    body = json.dumps(
        {"package": {"name": name, "ecosystem": "npm"}, "version": version}
    ).encode()
    request = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "bluedesk"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode())
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    ids: list[str] = []
    summaries: list[str] = []
    for vuln in payload.get("vulns") or []:
        if not isinstance(vuln, dict):
            continue
        candidates = [vuln.get("id")]
        aliases = vuln.get("aliases") or []
        if isinstance(aliases, list):
            candidates.extend(aliases)
        for item in candidates:
            if isinstance(item, str) and (item.startswith("MAL-") or item.startswith("GHSA-")) and item not in ids:
                ids.append(item)
        summary = vuln.get("summary")
        if isinstance(summary, str) and summary and summary not in summaries:
            summaries.append(summary)
    return ids, "; ".join(summaries)


def _indicator(ioc: str) -> str:
    live = _refang(ioc)
    known = _local_hit(live)
    shown = _defang(live)
    verdict = "known-bad" if known else "no match"
    return "\n".join(
        [
            f"{NAME}: {shown}",
            f"verdict: {verdict}",
            "source: local",
        ]
    )


def _local_hit(text: str) -> bool:
    lowered = text.strip().lower().rstrip("/")
    urls = {item.lower().rstrip("/") for item in _LOCAL_MALICIOUS_URLS}
    if lowered in urls:
        return True
    host = _host(lowered)
    if host:
        for item in _STAGER_HOSTS:
            if host == item or host.endswith("." + item):
                return True
        for url in urls:
            if host in url:
                return True
    return False


def _host(text: str) -> str:
    value = text
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/")[0].split(":")[0]
    return value.lower()


def _refang(text: str) -> str:
    value = text.replace("[.]", ".").replace("(.)", ".")
    value = re.sub(r"(?i)hxxps://", "https://", value)
    value = re.sub(r"(?i)hxxp://", "http://", value)
    return value


def _defang(text: str) -> str:
    value = text.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return value.replace(".", "[.]")
