"""Public data sources. Only package names, versions and advisory ids are sent out."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from pathlib import Path

from . import __version__

OSV = "https://api.osv.dev/v1"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?limit=100&cve="
APPLE_URL = "https://support.apple.com/en-us/100100"


def _http(url: str, data: bytes | None = None) -> bytes:
    headers = {"User-Agent": f"vulnping/{__version__}"}
    if data:
        headers["Content-Type"] = "application/json"
    with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=30) as response:
        return response.read()


def parse_apple(html: str) -> list[tuple[str, str]]:
    """(macOS version, security notes url) for every release row."""
    out = []
    for row in re.findall(r"<tr.*?</tr>", html, re.S):
        cell = re.search(r"<td.*?</td>", row, re.S)
        if not cell:
            continue
        text = " ".join(unescape(re.sub(r"<[^>]+>", " ", cell[0])).split())
        version = re.match(r"macOS [A-Za-z ]+?(\d+(?:\.\d+)+)", text)
        if version:
            link = re.search(r'href="([^"]+)"', cell[0])
            url = urllib.request.urljoin(APPLE_URL, link[1]) if link else APPLE_URL
            out.append((version[1], url))
    return out


class Sources:
    def __init__(self, cache: Path, http=_http):
        self.cache = Path(cache)
        self.http = http

    def _cached(self, key: str, max_age: float | None, fetch) -> bytes:
        path = self.cache / hashlib.sha256(key.encode()).hexdigest()[:32]
        if path.exists() and (max_age is None or time.time() - path.stat().st_mtime < max_age):
            return path.read_bytes()
        data = fetch()
        self.cache.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
        return data

    def _get(self, url: str, max_age: float) -> bytes:
        return self._cached(url, max_age, lambda: self.http(url))

    def osv_query(self, packages: list[tuple[str, str, str]]) -> dict:
        """(ecosystem, name, version) -> [(advisory id, modified)]"""
        found: dict = {p: [] for p in packages}
        pending = [(p, None) for p in packages]
        while pending:
            chunk, pending = pending[:1000], pending[1000:]
            queries = [{"package": {"ecosystem": p[0], "name": p[1]}, "version": p[2]}
                       | ({"page_token": token} if token else {}) for p, token in chunk]
            results = json.loads(self.http(f"{OSV}/querybatch", json.dumps({"queries": queries}).encode()))["results"]
            for (package, _), result in zip(chunk, results, strict=True):
                found[package] += [(v["id"], v.get("modified", "")) for v in result.get("vulns", [])]
                if result.get("next_page_token"):
                    pending.append((package, result["next_page_token"]))
        return found

    def osv_records(self, ids: dict[str, str]) -> dict[str, dict]:
        """{id: modified} -> {id: record}. A record is fetched again only when it was modified."""
        def one(item):
            vid, modified = item
            url = f"{OSV}/vulns/{urllib.request.quote(vid)}"
            return vid, json.loads(self._cached(url + modified, None, lambda: self.http(url)))

        with ThreadPoolExecutor(8) as pool:
            return dict(pool.map(one, ids.items()))

    def kev(self) -> list[dict]:
        return json.loads(self._get(KEV_URL, 3000))["vulnerabilities"]

    def epss(self, cves) -> dict[str, float]:
        cves = sorted(cves)
        out = {}
        for i in range(0, len(cves), 100):
            data = json.loads(self._get(EPSS_URL + ",".join(cves[i:i + 100]), 20 * 3600))
            out |= {d["cve"]: float(d["epss"]) for d in data["data"]}
        return out

    def apple_releases(self) -> list[tuple[str, str]]:
        releases = parse_apple(self._get(APPLE_URL, 3000).decode("utf-8", "replace"))
        if not releases:
            raise ValueError("no macOS releases on Apple's page")
        return releases

    def apple_notes(self, url: str) -> str:
        if url == APPLE_URL:
            return ""
        return re.sub(r"<[^>]+>", " ", self._get(url, 20 * 3600).decode("utf-8", "replace"))

    def brew_vulns(self) -> dict:
        def fetch():
            env = os.environ | {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1"}
            done = subprocess.run(["brew", "vulns", "--json"], capture_output=True, timeout=300, env=env)
            json.loads(done.stdout)["findings"]  # exit code is 1 when there are findings
            return done.stdout

        return json.loads(self._cached("brew-vulns", 6 * 3600, fetch))


def has_brew() -> bool:
    return shutil.which("brew") is not None
