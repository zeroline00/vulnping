from __future__ import annotations

import argparse
import json
import os
import platform
import tomllib
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from . import __version__, inventory, notify, scan, sources
from . import state as st

HOME = Path.home()
DEFAULTS = {
    "roots": ["~", "~/.npm/_npx"], "exclude": [], "max_depth": 4, "digest_hour": 9, "notify_command": [],
    "brew": True, "apps": True, "macos": True, "lang": "ko" if os.environ.get("LANG", "").startswith("ko") else "en",
}


def paths() -> tuple[Path, Path, Path]:
    """config file, state file, cache directory (XDG variables are honoured)."""
    def base(var, default):
        return Path(os.environ.get(var) or HOME / default) / "vulnping"

    return (base("XDG_CONFIG_HOME", ".config") / "config.toml", base("XDG_STATE_HOME", ".local/state") / "state.json",
            base("XDG_CACHE_HOME", ".cache"))


def load_config(path: Path) -> dict:
    try:
        return DEFAULTS | tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return dict(DEFAULTS)


def do_scan(config: dict, cache: Path) -> scan.Result:
    errors: list = []
    components = inventory.collect(
        [Path(r).expanduser() for r in config["roots"]], set(config["exclude"]), errors, config["max_depth"])
    mac = platform.system() == "Darwin"
    result = scan.run(
        sources.Sources(cache), components,
        inventory.apps() if mac and config["apps"] else [],
        macos=platform.mac_ver()[0] if mac and config["macos"] else None,
        brew=config["brew"] and sources.has_brew(), now=datetime.now())
    result.errors = errors
    return result


def notify_new(result: scan.Result, state_path: Path, send, now: datetime, digest_hour: int, lang: str) -> int:
    """Send what is new. Nothing is marked as reported unless delivery succeeds."""
    state = st.load(state_path)
    st.record_sources(state, result.sources, now)
    state["components"] = result.components
    plan = st.plan(state, result.findings, now, digest_hour)
    ok = True
    if plan:
        ok = all([send(m) for m in notify.messages(plan, lang)])
    if ok:
        st.commit(state, plan, now)
    st.save(state, state_path)
    return 0 if ok else 1


def report(result: scan.Result, lang: str) -> str:
    grouped = notify.group(result.findings)
    out = [notify.block(g, lang) for g in grouped if any(f.level != "other" for f in g)]
    rest = [g for g in grouped if all(f.level == "other" for f in g)]
    if rest:
        out.append(f"{notify.TEXT[lang]['other']}: " + ", ".join(f"{g[0].name} {g[0].version} ({len(g)})" for g in rest))
    failed = [f"{name}: {err}" for name, err in result.sources.items() if err]
    if failed or result.errors:
        out.append("⚠️ " + "; ".join(failed + result.errors))
    summary = f"{result.components} components, {len(result.findings)} findings"
    return "\n\n".join(out + [summary])


def cmd_check(args, config, state_path, cache) -> int:
    result = do_scan(config, cache)
    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in result.findings], "sources": result.sources,
                          "components": result.components, "unreadable": result.errors}, ensure_ascii=False))
    else:
        print(report(result, config["lang"]))
    if args.dry_run or not config["notify_command"]:
        return 2 if any(result.sources.values()) else 0
    return notify_new(result, state_path, notify.command_sender(config["notify_command"]), datetime.now(),
                      config["digest_hour"], config["lang"])


def matching(result: scan.Result, query: str) -> list:
    return [f for f in result.findings if query.lower() in (i.lower() for i in f.ids)]


def cmd_show(args, config, state_path, cache) -> int:
    result = do_scan(config, cache)
    found = matching(result, args.id)
    kev = next((e for e in result.kev if e["cveID"].lower() == args.id.lower()), None)
    failed = sorted(name for name, err in result.sources.items() if err)
    if args.json:
        print(json.dumps({"id": args.id, "affected": [asdict(f) for f in found], "kev": kev,
                          "failed_sources": failed}, ensure_ascii=False))
    else:
        if kev:
            print(f"CISA KEV {kev.get('dateAdded')}: {kev.get('vulnerabilityName')}")
        for g in notify.group(found):
            print(notify.block(g, config["lang"]))
        if not found:
            print("No match in this machine's inventory.")
        if failed:
            print(f"Incomplete, these sources failed: {', '.join(failed)}")
    return 2 if failed else 0


def cmd_ack(args, config, state_path, cache) -> int:
    found = matching(do_scan(config, cache), args.id)
    if not found:
        print(f"{args.id}: not found in the current scan")
        return 1
    state = st.load(state_path)
    st.ack(state, found, args.reason)
    st.save(state, state_path)
    print(f"hidden: {', '.join(f'{f.name} {f.version}' for f in found)}")
    return 0


def cmd_status(args, config, state_path, cache) -> int:
    state = st.load(state_path)
    print(f"components: {state.get('components', 0)}, reported: {len(state['seen'])}")
    for name, src in sorted(state["sources"].items()):
        error = f"  failing since {src['error_since']}: {src['error']}" if src.get("error") else ""
        print(f"{name}: last ok {src.get('last_ok', 'never')}{error}")
    if not state["sources"]:
        print("no scheduled check has run yet")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="vulnping", description="Get pinged when something you run is in danger.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--config", type=Path, help="config file (default ~/.config/vulnping/config.toml)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check", help="scan and notify")
    p.add_argument("--json", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="no notification, nothing recorded")
    p = sub.add_parser("show", help="does this CVE affect me?")
    p.add_argument("id")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("ack", help="hide an item until its level rises")
    p.add_argument("id")
    p.add_argument("--reason", default="")
    sub.add_parser("status", help="when each source last succeeded")
    args = parser.parse_args(argv)
    config_path, state_path, cache = paths()
    config = load_config(args.config or config_path)
    commands = {"check": cmd_check, "show": cmd_show, "ack": cmd_ack, "status": cmd_status}
    return commands[args.command](args, config, state_path, cache)
