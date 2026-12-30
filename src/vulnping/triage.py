"""Matching and alert levels. Pure functions: no network, no disk."""
from __future__ import annotations

import re
from dataclasses import dataclass

RANK = {"other": 0, "severe": 1, "malware": 2, "exploited": 3}
EPSS_SEVERE = 0.10
_SEVERITY = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_EXPLOITED_WORDS = re.compile(r"actively exploited|may have been exploited|have been exploited", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d+")

# app bundle name -> (KEV vendorProject, KEV product substring), lower case
APP_ALIASES = {
    "Google Chrome": ("google", "chrom"),
    "Firefox": ("mozilla", "firefox"),
    "Microsoft Edge": ("microsoft", "edge"),
    "Microsoft Word": ("microsoft", "office"),
    "Microsoft Excel": ("microsoft", "office"),
    "Adobe Acrobat Reader": ("adobe", "acrobat"),
    "RustDesk": ("rustdesk", ""),
    "Telegram": ("telegram", ""),
    "Obsidian": ("obsidian", ""),
    "Tailscale": ("tailscale", ""),
    "zoom.us": ("zoom", ""),
    "Slack": ("slack", ""),
    "Visual Studio Code": ("microsoft", "visual studio code"),
    "Docker": ("docker", ""),
    "Notion": ("notion", ""),
    "Xcode": ("apple", "xcode"),
    "TeamViewer": ("teamviewer", ""),
    "AnyDesk": ("anydesk", ""),
    "7-Zip": ("7-zip", ""),
    "VLC": ("videolan", ""),
}


@dataclass(frozen=True)
class Component:
    ecosystem: str  # "npm", "PyPI", "app"
    name: str
    version: str
    projects: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    ecosystem: str
    name: str
    version: str
    level: str
    ids: tuple[str, ...]  # CVE ids first
    title: str
    projects: tuple[str, ...] = ()
    fix: str = ""
    url: str = ""
    unconfirmed: bool = False  # no version range to compare against


def version_key(version: str) -> tuple:
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", version.strip())
    if not m:
        return ((), 0, version)
    nums = [int(n) for n in m.group(1).split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    rest = m.group(2)
    pre = bool(rest) and not rest.startswith(("+", ".post", "_"))
    return (tuple(nums), 0 if pre else 1, rest)


def sort_ids(ids) -> tuple[str, ...]:
    return tuple(sorted(set(ids), key=lambda i: (not i.startswith("CVE-"), i)))


def _level(ids, severity: int, malware: bool, kev: set, epss: dict) -> str:
    if kev.intersection(ids):
        return "exploited"
    if malware:
        return "malware"
    likely = max((epss.get(i, 0.0) for i in ids), default=0.0)
    if severity >= 4 or (severity == 3 and likely >= EPSS_SEVERE):
        return "severe"
    return "other"


def is_malware(record: dict) -> bool:
    ids = [record.get("id", ""), *record.get("aliases", [])]
    cwes = (record.get("database_specific") or {}).get("cwe_ids") or []
    return any(i.startswith("MAL-") for i in ids) or "CWE-506" in cwes


def _groups(records: list[dict]) -> list[tuple[set, list]]:
    groups: list[tuple[set, list]] = []
    for record in records:
        ids = {record["id"], *record.get("aliases", [])}
        members = [record]
        for group in [g for g in groups if g[0] & ids]:
            groups.remove(group)
            ids |= group[0]
            members += group[1]
        groups.append((ids, members))
    return groups


def _fixed_version(component: Component, records: list[dict]) -> str:
    current = version_key(component.version)
    found = []
    for record in records:
        for affected in record.get("affected", []):
            if affected.get("package", {}).get("name", "").lower() != component.name.lower():
                continue
            for rng in affected.get("ranges", []):
                if rng.get("type") == "GIT":
                    continue
                found += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    above = [v for v in found if version_key(v) > current]
    return min(above, key=version_key) if above else ""


def package_findings(component: Component, records: list[dict], kev: set, epss: dict) -> list[Finding]:
    out = []
    for ids, members in _groups([r for r in records if not r.get("withdrawn")]):
        severity = max(
            _SEVERITY.get(str((r.get("database_specific") or {}).get("severity", "")).upper(), 0) for r in members
        )
        ordered = sort_ids(ids)
        title = next((r["summary"] for r in members if r.get("summary")), ordered[0])
        out.append(Finding(
            component.ecosystem, component.name, component.version,
            _level(ids, severity, any(map(is_malware, members)), kev, epss),
            ordered, title, component.projects, _fixed_version(component, members),
            f"https://osv.dev/vulnerability/{sorted(r['id'] for r in members)[0]}",
        ))
    return out


def brew_findings(data: dict, kev: set, epss: dict) -> list[Finding]:
    out = []
    for item in data.get("findings", []):
        for v in item.get("vulnerabilities", []):
            ids = sort_ids([v["id"], *v.get("aliases", [])])
            severity = _SEVERITY.get(str(v.get("severity", "")).upper(), 0)
            out.append(Finding(
                "Homebrew", item["formula"], item["version"], _level(ids, severity, False, kev, epss),
                ids, v.get("summary") or ids[0], url=f"https://osv.dev/vulnerability/{ids[0]}",
            ))
    return out


def missing_macos(current: str, releases: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Releases newer than `current` within the same major version, newest first."""
    major = current.split(".")[0]
    newer = [r for r in releases if r[0].split(".")[0] == major and version_key(r[0]) > version_key(current)]
    return sorted(newer, key=lambda r: version_key(r[0]), reverse=True)


def macos_finding(current: str, missing: list, notes: dict, kev: set) -> Finding | None:
    if not missing:
        return None
    texts = [notes.get(url, "") for _, url in missing]
    cves = {c for t in texts for c in _CVE.findall(t)}
    exploited = bool(cves & kev) or any(map(_EXPLOITED_WORDS.search, texts))
    latest, url = missing[0]
    ids = sort_ids(cves & kev) + (f"macOS-{latest}",)
    return Finding("macOS", "macOS", current, "exploited" if exploited else "other", ids,
                   f"Security update {latest} is not installed", fix=latest, url=url)


def app_findings(apps: list[Component], kev_entries: list[dict], since: str) -> list[Finding]:
    """KEV has no version ranges, so these are 'please check', only for recent entries."""
    out = []
    for app in apps:
        alias = APP_ALIASES.get(app.name)
        if not alias:
            continue
        vendor, product = alias
        for e in kev_entries:
            if (e.get("dateAdded", "") >= since and vendor in e.get("vendorProject", "").lower()
                    and product in e.get("product", "").lower()):
                out.append(Finding(
                    "app", app.name, app.version, "exploited", (e["cveID"],),
                    e.get("vulnerabilityName", e["cveID"]),
                    url=f"https://nvd.nist.gov/vuln/detail/{e['cveID']}", unconfirmed=True,
                ))
    return out
