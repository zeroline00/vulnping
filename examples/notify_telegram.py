"""Send stdin to Telegram. Set TOKEN_FILE and CHAT_FILE to files readable only by you (chmod 600)."""
import pathlib
import sys
import urllib.parse
import urllib.request

TOKEN_FILE = pathlib.Path("~/.config/vulnping/telegram.token").expanduser()
CHAT_FILE = pathlib.Path("~/.config/vulnping/telegram.chat").expanduser()

try:
    url = f"https://api.telegram.org/bot{TOKEN_FILE.read_text().strip()}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": CHAT_FILE.read_text().strip(), "text": sys.stdin.read(),
                                   "disable_web_page_preview": "true"}).encode()
    urllib.request.urlopen(url, data, timeout=30).read()
except Exception as e:  # never print the URL: it contains the token
    sys.exit(f"telegram: {type(e).__name__}")
