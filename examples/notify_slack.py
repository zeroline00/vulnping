"""Send stdin to a Slack incoming webhook kept in a file readable only by you (chmod 600)."""
import json
import pathlib
import sys
import urllib.request

WEBHOOK_FILE = pathlib.Path("~/.config/vulnping/slack.webhook").expanduser()

try:
    request = urllib.request.Request(WEBHOOK_FILE.read_text().strip(), json.dumps({"text": sys.stdin.read()}).encode(),
                                     {"Content-Type": "application/json"})
    urllib.request.urlopen(request, timeout=30).read()
except Exception as e:
    sys.exit(f"slack: {type(e).__name__}")
