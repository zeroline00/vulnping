"""Turn findings into short messages and hand them to the user's command."""
from __future__ import annotations

import subprocess

from .triage import RANK, sort_ids, version_key

LIMIT = 3500
DIGEST_LINES = 20
ICON = {"exploited": "🔴", "malware": "☠️", "severe": "🟠", "other": "⚪"}
TEXT = {
    "en": {
        "exploited": "Exploited now", "malware": "Malicious package", "severe": "Critical", "other": "Other",
        "used": "used by", "fix": "fix: update to", "brew": "fix: brew upgrade",
        "check": "please check: your version may already be fixed",
        "mal": "remove it, then rotate any token that environment could read",
        "first": "vulnping first scan: {urgent} urgent, {other} other. Details: vulnping check",
        "digest": "vulnping daily summary", "more": "+{n} more (vulnping check)",
        "stale": "⚠️ No successful check for 24h: {names}",
    },
    "ko": {
        "exploited": "악용 중", "malware": "악성 패키지", "severe": "심각", "other": "기타",
        "used": "쓰는 곳", "fix": "조치: 업데이트", "brew": "조치: brew upgrade",
        "check": "확인 필요: 이미 고쳐진 버전일 수 있음",
        "mal": "제거한 뒤, 그 환경에서 읽을 수 있던 토큰을 교체",
        "first": "vulnping 첫 검사: 즉시 확인 {urgent}건, 기타 {other}건. 전체: vulnping check",
        "digest": "vulnping 하루 요약", "more": "외 {n}개 (vulnping check)",
        "stale": "⚠️ 24시간 넘게 확인하지 못함: {names}",
    },
}


def group(findings) -> list[list]:
    """One block per installed package, worst first."""
    groups: dict = {}
    for f in findings:
        groups.setdefault((f.ecosystem, f.name, f.version), []).append(f)
    return sorted(groups.values(), key=lambda g: (-max(RANK[f.level] for f in g), g[0].ecosystem, g[0].name))


def block(found: list, lang: str) -> str:
    t = TEXT[lang]
    worst = max(found, key=lambda f: RANK[f.level])
    f = found[0]
    ids = sort_ids(i for x in found for i in x.ids[:1])
    shown = ", ".join(ids[:3]) + (f" +{len(ids) - 3}" if len(ids) > 3 else "")
    lines = [f"{ICON[worst.level]} {t[worst.level]} · {f.name} {f.version} ({f.ecosystem})",
             f"{shown} · {worst.title[:120]}"]
    if f.projects:
        lines.append(f"{t['used']}: {', '.join(f.projects[:6])}" + (" …" if len(f.projects) > 6 else ""))
    fixes = [x.fix for x in found if x.fix]
    if any(x.level == "malware" for x in found):
        lines.append(t["mal"])
    elif fixes:
        lines.append(f"{t['fix']} {max(fixes, key=version_key)}")
    elif f.ecosystem == "Homebrew":
        lines.append(f"{t['brew']} {f.name}")
    if any(x.unconfirmed for x in found):
        lines.append(t["check"])
    if worst.url:
        lines.append(worst.url)
    return "\n".join(lines)


def messages(plan, lang: str) -> list[str]:
    t = TEXT[lang]
    blocks = []
    if plan.first:
        blocks.append(t["first"].format(urgent=len(plan.urgent), other=len(plan.digest)))
        shown = group(plan.urgent)
        blocks += [block(g, lang) for g in shown[:DIGEST_LINES]]
        if len(shown) > DIGEST_LINES:
            blocks.append(t["more"].format(n=len(shown) - DIGEST_LINES))
    else:
        blocks += [block(g, lang) for g in group(plan.urgent)]
        if plan.digest:
            grouped = group(plan.digest)
            lines = [t["digest"]] + [f"· {g[0].name} {g[0].version}: {len(g)}" for g in grouped[:DIGEST_LINES]]
            if len(grouped) > DIGEST_LINES:
                lines.append(t["more"].format(n=len(grouped) - DIGEST_LINES))
            blocks.append("\n".join(lines))
    if plan.stale:
        blocks.append(t["stale"].format(names=", ".join(plan.stale)))

    out: list[str] = []
    for b in blocks:
        if out and len(out[-1]) + len(b) + 2 <= LIMIT:
            out[-1] += "\n\n" + b
        else:
            out.append(b[:LIMIT])
    return out


def command_sender(command: list[str]):
    def send(text: str) -> bool:
        try:
            return subprocess.run(command, input=text, text=True, timeout=60).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    return send
