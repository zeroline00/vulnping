"""Find what is installed, without running any package manager."""
from __future__ import annotations

import json
import os
import plistlib
import re
import tomllib
from pathlib import Path

from .triage import Component

SKIP_DIRS = {"node_modules", "__pycache__", "Library", "Applications", "Desktop", "Documents", "Downloads",
             "Pictures", "Music", "Movies", "Google Drive"}
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)\s*(?:[;#\\]|--|$)")
_REGISTRY = "https://registry.npmjs.org/"


def pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _venv(venv: Path):
    for info in venv.glob("lib/python*/site-packages/*.dist-info"):
        if (info / "direct_url.json").exists():  # local or git install: not the public package
            continue
        name, _, version = info.name.removesuffix(".dist-info").rpartition("-")
        if name:
            yield "PyPI", pypi_name(name), version


def _requirements(path: Path):
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _PIN.match(line.strip())
        if m:
            yield "PyPI", pypi_name(m[1]), m[2]


def _uv_lock(path: Path):
    for pkg in tomllib.loads(path.read_text(encoding="utf-8")).get("package", []):
        if str(pkg.get("source", {}).get("registry", "")).startswith("https://pypi.org/") and pkg.get("version"):
            yield "PyPI", pypi_name(pkg["name"]), pkg["version"]


def _package_lock(path: Path):
    for key, pkg in json.loads(path.read_text(encoding="utf-8")).get("packages", {}).items():
        if key and pkg.get("version") and str(pkg.get("resolved", "")).startswith(_REGISTRY):
            yield "npm", pkg.get("name") or key.rsplit("node_modules/", 1)[-1], pkg["version"]


def _project(directory: Path, filenames: set, errors: list):
    venvs = [directory / v for v in (".venv", "venv") if (directory / v).is_dir()]
    readers = [(_venv, v) for v in venvs]
    if not venvs:
        readers += [(f, directory / n) for n, f in (("uv.lock", _uv_lock), ("requirements.txt", _requirements))
                    if n in filenames]
    if "package-lock.json" in filenames:
        readers.append((_package_lock, directory / "package-lock.json"))
    for reader, path in readers:
        try:
            yield from list(reader(path))
        except (OSError, ValueError, KeyError, AttributeError) as e:
            errors.append(f"{directory.name}/{path.name}: {type(e).__name__}")


def collect(roots, exclude=frozenset(), errors: list | None = None, max_depth: int = 4) -> list[Component]:
    errors = [] if errors is None else errors
    found: dict[tuple, set] = {}
    for root in map(Path, roots):
        for current, dirs, files in os.walk(root):
            directory = Path(current)
            depth = len(directory.relative_to(root).parts)
            label = "npx cache" if "_npx" in directory.parts else directory.name
            for key in _project(directory, set(files), errors):
                if key[1] not in exclude:
                    found.setdefault(key, set()).add(label)
            dirs[:] = [] if depth >= max_depth else [
                d for d in dirs if d not in SKIP_DIRS and not d.startswith(".") and d != "venv"]
    return [Component(*key, tuple(sorted(projects))) for key, projects in sorted(found.items())]


def apps(directory: Path = Path("/Applications")) -> list[Component]:
    out = []
    for plist in sorted(Path(directory).glob("*.app/Contents/Info.plist")):
        try:
            version = str(plistlib.loads(plist.read_bytes()).get("CFBundleShortVersionString", ""))
        except (OSError, ValueError, plistlib.InvalidFileException):
            continue
        out.append(Component("app", plist.parents[1].stem, version))
    return out
