# vulnping

[한국어](README.ko.md)

Get pinged when something **you actually have installed** is exploited, malicious or critical.

vulnping finds the dependencies of the projects in your home folder, your Homebrew formulae, your macOS
version and a few well-known apps, checks them against public data, and tells you once. No server, no
account, no dependencies, nothing to keep a watchlist of.

It cannot warn you about a zero-day nobody has disclosed. It shortens the time between "disclosed or
exploited" and "you know it is on your machine".

## Quick start

Needs Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```sh
uv tool install git+https://github.com/zeroline00/vulnping
vulnping check --dry-run          # scan and print, send nothing
vulnping show CVE-2026-12345      # does this one affect me?
```

## What is checked

| What | Read from | Compared with |
|---|---|---|
| Python | `.venv`, else `uv.lock` / `requirements.txt` pins | OSV |
| npm | `package-lock.json` (v2, v3) | OSV |
| Homebrew formulae | `brew vulns` (built into recent Homebrew) | OSV |
| macOS | your version | Apple security releases |
| Apps | `/Applications` | CISA KEV (no version ranges, so reported as "please check") |

## When you are told

| Level | Rule | Sent |
|---|---|---|
| Exploited | in CISA KEV, or a missing macOS update Apple says was exploited | at once |
| Malicious package | `MAL-` advisory or CWE-506 | at once |
| Critical | CRITICAL, or HIGH with EPSS ≥ 10% | at once |
| Other | everything else | daily summary, only if something is new |

Each item is reported once, and again only if its level rises. A source that has not answered for 24 hours
is reported too: silence never means "safe".

## Alerts

vulnping pipes each message to a command of yours. See [examples/](examples/) for Telegram, Slack and a
launchd schedule. `~/.config/vulnping/config.toml`:

```toml
notify_command = ["python3", "/path/to/notify_telegram.py"]
lang = "en"                  # or "ko"
digest_hour = 9
roots = ["~", "~/.npm/_npx"] # Desktop, Documents and Downloads are skipped unless listed here
exclude = ["my-private-package"]
# brew = false / apps = false / macos = false
```

`vulnping ack CVE-… --reason "…"` hides an item until its level rises. `vulnping status` shows when each
source last succeeded.

## Privacy

Public package names and versions go to OSV.dev; advisory ids go to FIRST EPSS; macOS security pages are
fetched from Apple. Project names and paths are never sent to them. Alerts go only where your own command
sends them (they include project folder names). Packages from private registries in `package-lock.json`,
and local or git installs, are skipped; use `exclude` for anything else.

## Limits

Gradle, Maven, Go, Rust, containers and app vulnerabilities outside CISA KEV are not covered.
For those, look at [osv-scanner](https://github.com/google/osv-scanner),
[kemal-arslan/patchbell](https://github.com/kemal-arslan/patchbell) (a watchlist you maintain) or
[OpenCVE](https://github.com/opencve/opencve).

## Agent skill

[skills/vulnping](skills/vulnping/SKILL.md) lets a coding agent answer "am I affected?".

MIT
