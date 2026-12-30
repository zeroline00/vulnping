"""What has already been reported, so each thing is said once."""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .triage import RANK, Finding

STALE_AFTER = timedelta(hours=24)


@dataclass
class Plan:
    first: bool = False
    urgent: list[Finding] = field(default_factory=list)
    digest: list[Finding] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)

    def __bool__(self):
        return bool(self.urgent or self.digest or self.stale)


def new() -> dict:
    return {"initialized": False, "seen": {}, "sources": {}, "last_digest": ""}


def load(path: Path) -> dict:
    try:
        return new() | json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return new()


def save(state: dict, path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def _keys(f: Finding) -> list[str]:
    return [f"{f.ecosystem}:{f.name}@{f.version}:{i}" for i in f.ids]


def _is_new(state: dict, f: Finding) -> bool:
    ranks = [RANK[state["seen"][k]["level"]] for k in _keys(f) if k in state["seen"]]
    return not ranks or RANK[f.level] > max(ranks)


def plan(state: dict, findings: list[Finding], now: datetime, digest_hour: int) -> Plan:
    out = Plan(first=not state["initialized"])
    fresh = [f for f in findings if _is_new(state, f)]
    fresh.sort(key=lambda f: (-RANK[f.level], f.ecosystem, f.name))
    out.urgent = [f for f in fresh if f.level != "other"]
    digest_due = out.first or (now.hour >= digest_hour and state["last_digest"] != now.date().isoformat())
    if digest_due:
        out.digest = [f for f in fresh if f.level == "other"]
    for name, src in sorted(state["sources"].items()):
        failing = src.get("error_since")
        if (failing and now - datetime.fromisoformat(failing) >= STALE_AFTER
                and src.get("warned") != now.date().isoformat()):
            out.stale.append(name)
    return out


def _mark(state: dict, f: Finding, **extra) -> None:
    for key in _keys(f):
        state["seen"][key] = {"level": f.level, **extra}


def commit(state: dict, sent: Plan, now: datetime) -> None:
    """Call only after the message was delivered."""
    for f in sent.urgent + sent.digest:
        _mark(state, f, at=now.isoformat(timespec="seconds"))
    if sent.digest or sent.first:
        state["last_digest"] = now.date().isoformat()
    for name in sent.stale:
        state["sources"][name]["warned"] = now.date().isoformat()
    state["initialized"] = True


def ack(state: dict, findings: list[Finding], reason: str = "") -> None:
    for f in findings:
        _mark(state, f, acked=reason or True)


def record_sources(state: dict, results: dict[str, str | None], now: datetime) -> None:
    """results: source name -> None on success, or an error message."""
    for name, error in results.items():
        src = state["sources"].setdefault(name, {})
        if error is None:
            src.update(last_ok=now.isoformat(timespec="seconds"), error="", error_since="", warned="")
        else:
            src["error"] = error[:200]
            src["error_since"] = src.get("error_since") or now.isoformat(timespec="seconds")
