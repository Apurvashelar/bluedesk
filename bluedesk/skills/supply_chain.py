"""npm dependency audit: local advisory table plus OSV querybatch. Never installs anything.

Local table: bluedesk.logic (chalk 5.6.1, debug 4.4.2 from the September 2025 npm hijack).
Live: POST https://api.osv.dev/v1/querybatch for every exact version, 6 s timeout.
Offline (BLUEDESK_OFFLINE=1 or online=False): local table only.
Spec checks follow Socket.dev alert names: git dependency, http dependency, possible typosquat.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from bluedesk.logic import _exact, rereview

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_TIMEOUT = 6
_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_MAX_QUERIES = 500

# Popular npm names, for an edit-distance-1 typosquat check (Socket.dev "possible typosquat").
TOP_NPM = frozenset(
    """
    react react-dom react-router react-router-dom react-scripts redux react-redux next vue nuxt svelte angular
    express koa fastify hapi cors body-parser cookie-parser helmet morgan multer compression dotenv
    axios node-fetch request got superagent ws socket.io socket.io-client
    lodash underscore ramda moment dayjs date-fns uuid nanoid chalk debug commander yargs minimist inquirer
    ora colors kleur picocolors semver glob rimraf mkdirp fs-extra chokidar cross-env concurrently nodemon
    typescript ts-node tslib babel-loader webpack webpack-cli vite rollup esbuild parcel postcss autoprefixer
    tailwindcss sass less eslint prettier jest mocha chai sinon vitest cypress playwright puppeteer
    mongoose mongodb mysql mysql2 pg sequelize prisma typeorm redis ioredis knex sqlite3
    jsonwebtoken bcrypt bcryptjs passport crypto-js validator joi zod yup ethers web3 bignumber.js
    express-validator express-session classnames prop-types styled-components emotion framer-motion
    bootstrap jquery three d3 chart.js handlebars ejs pug marked highlight.js
    """.split()
)


# Real, popular packages that sit one edit away from a TOP_NPM name.
_NOT_SQUATS = frozenset(
    "preact color tslint sqlite dotenvx chai chalk-template koa-body redux-saga mysql2 vitest vite-node "
    "nuxt3 yarn react-is express-ws".split()
)


def _offline() -> bool:
    return os.environ.get("BLUEDESK_OFFLINE", "").strip() == "1"


def _open(request: urllib.request.Request, timeout: float):
    """Single network seam; tests patch this."""
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - fixed https host


def _edit1(a: str, b: str) -> bool:
    """True when a and b differ by exactly one insert, delete, substitute, or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1 :]


def typosquat_of(name: str) -> str:
    """The popular package this name is one edit away from, or ''."""
    bare = name.split("/")[-1].lower()
    if name.lower() in TOP_NPM or name.lower() in _NOT_SQUATS or len(bare) < 5:
        return ""
    for popular in sorted(TOP_NPM):
        if len(popular) >= 5 and _edit1(bare, popular):
            return popular
    return ""


def spec_issue(spec: object) -> str:
    """Socket.dev-style alert for a non-registry spec: git or http(s) tarball dependency."""
    if not isinstance(spec, str):
        return ""
    text = spec.strip().lower()
    if text.startswith(("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:")) or re.match(
        r"^[a-z0-9-]+/[a-z0-9._-]+(#.*)?$", text
    ):
        return "git dependency (not from the npm registry)"
    if text.startswith(("http://", "https://")):
        return "http tarball dependency (not from the npm registry)"
    return ""


def _iter_deps(pkg: dict):
    for field in _DEP_FIELDS:
        block = pkg.get(field) if isinstance(pkg, dict) else None
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            if isinstance(name, str):
                yield field, name, spec


def osv_querybatch(pairs: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]] | None:
    """{(name, version): [vuln ids]} from OSV, or None when OSV is unreachable."""
    if not pairs:
        return {}
    pairs = pairs[:_MAX_QUERIES]
    body = json.dumps(
        {"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in pairs]}
    ).encode()
    request = urllib.request.Request(
        OSV_BATCH_URL,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "bluedesk-vuln-agent"},
    )
    try:
        with _open(request, OSV_TIMEOUT) as response:
            payload = json.loads(response.read(4_000_000).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - URLError, IncompleteRead, bad JSON: fall back to the local table
        return None
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list):
        return None
    out: dict[tuple[str, str], list[str]] = {}
    for pair, row in zip(pairs, results):
        vulns = row.get("vulns") if isinstance(row, dict) else None
        ids = [v.get("id") for v in vulns or [] if isinstance(v, dict) and v.get("id")]
        out[pair] = ids
    return out


def audit_package_json(pkg: dict, online: bool = True) -> list[dict]:
    """One dict per dependency: name, spec, exact_version, advisories, fix, malicious, issues, field.

    Known-malicious pins come from the local table (all of them, via logic.rereview). With
    online=True and BLUEDESK_OFFLINE unset, exact versions are also checked with OSV querybatch.
    Never raises on odd input.
    """
    if not isinstance(pkg, dict):
        return []
    try:
        local = {pin.package: pin for pin in rereview(pkg).findings}
    except Exception:  # noqa: BLE001 - malformed package.json must not break the scan
        local = {}
    rows: list[dict] = []
    for field, name, spec in _iter_deps(pkg):
        exact = _exact(spec) or ""
        pin = local.get(name) if local.get(name) and local[name].from_version == exact else None
        issues = []
        issue = spec_issue(spec)
        if issue:
            issues.append(issue)
        squat = typosquat_of(name)
        if squat:
            issues.append(f"possible typosquat of '{squat}'")
        rows.append(
            {
                "name": name,
                "spec": spec if isinstance(spec, str) else json.dumps(spec),
                "exact_version": exact,
                "advisories": list(pin.advisory_ids) if pin else [],
                "fix": f"pin {pin.to_version}" if pin else "",
                "malicious": bool(pin),
                "issues": issues,
                "field": field,
                "source": "local advisory table" if pin else "",
            }
        )
    if online and not _offline():
        pairs = sorted({(r["name"], r["exact_version"]) for r in rows if r["exact_version"]})
        live = osv_querybatch(pairs)
        for row in rows:
            if live is None:
                row["osv"] = "unreachable"
                continue
            ids = live.get((row["name"], row["exact_version"]), []) if row["exact_version"] else []
            row["osv"] = "checked" if row["exact_version"] else "not exact"
            new = [i for i in ids if i not in row["advisories"]]
            if new:
                row["advisories"].extend(new)
                row["source"] = (row["source"] + " + OSV").lstrip(" +") if row["source"] else "OSV"
            if any(i.startswith("MAL-") for i in row["advisories"]):
                row["malicious"] = True
            if row["advisories"] and not row["fix"]:
                row["fix"] = "malicious release: remove it and pin a version published before the advisory" if row[
                    "malicious"
                ] else "upgrade to a version outside the advisory range (osv.dev/vulnerability/" + row["advisories"][0] + ")"
    return rows
