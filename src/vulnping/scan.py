"""One pass: fetch advisories for the inventory and turn them into findings."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import triage

APP_KEV_DAYS = 90


@dataclass
class Result:
    findings: list = field(default_factory=list)
    sources: dict = field(default_factory=dict)  # name -> None (ok) or error message
    components: int = 0
    kev: list = field(default_factory=list)
    errors: list = field(default_factory=list)  # unreadable local files


def _try(result: Result, name: str, default, call):
    """A failed source is recorded, never silently treated as 'nothing found'."""
    try:
        value = call()
    except Exception as e:  # noqa: BLE001
        result.sources[name] = f"{type(e).__name__}: {e}"
        return default
    result.sources.setdefault(name, None)
    return value


def run(fetch, components, apps, macos: str | None, brew: bool, now: datetime) -> Result:
    result = Result(components=len(components) + len(apps))
    result.kev = _try(result, "kev", [], fetch.kev)
    kev = {e["cveID"] for e in result.kev}

    packages = [(c.ecosystem, c.name, c.version) for c in components]
    hits = _try(result, "osv", {}, lambda: fetch.osv_query(packages)) if packages else {}
    wanted = {vid: modified for found in hits.values() for vid, modified in found}
    records = _try(result, "osv", {}, lambda: fetch.osv_records(wanted)) if wanted else {}
    brewed = _try(result, "brew", {}, fetch.brew_vulns) if brew else {}

    cves = {i for r in records.values() for i in [r.get("id", ""), *r.get("aliases", [])]}
    cves |= {v["id"] for item in brewed.get("findings", []) for v in item.get("vulnerabilities", [])}
    cves = {c for c in cves if c.startswith("CVE-")}
    epss = _try(result, "epss", {}, lambda: fetch.epss(cves)) if cves else {}

    for c in components:
        mine = [records[vid] for vid, _ in hits.get((c.ecosystem, c.name, c.version), []) if vid in records]
        result.findings += triage.package_findings(c, mine, kev, epss)
    result.findings += triage.brew_findings(brewed, kev, epss)

    if macos:
        def check_macos():
            missing = triage.missing_macos(macos, fetch.apple_releases())
            notes = {url: fetch.apple_notes(url) for _, url in missing}
            return triage.macos_finding(macos, missing, notes, kev)

        found = _try(result, "apple", None, check_macos)
        if found:
            result.findings.append(found)

    since = (now - timedelta(days=APP_KEV_DAYS)).date().isoformat()
    result.findings += triage.app_findings(apps, result.kev, since)
    return result
