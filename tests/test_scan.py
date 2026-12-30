import json
from datetime import datetime

from vulnping import cli, scan, sources
from vulnping.triage import Component

NOW = datetime(2026, 12, 30, 10, 0)
APPLE = """<table><tr><th>Name</th></tr>
<tr><td><a href="https://support.apple.com/en-us/1">macOS Golden Gate 27.3.1</a></td><td>x</td><td>21 Dec 2026</td></tr>
<tr><td><a href="/en-us/2">Safari 27.3.1</a></td><td>macOS Tahoe</td><td></td></tr>
<tr><td>macOS Golden Gate 27.0.1<br>No CVE entries.</td><td>x</td><td></td></tr></table>"""


def fake_http(log, fail=()):
    def http(url, data=None):
        log.append((url, data))
        if any(part in url for part in fail):
            raise OSError("boom")
        if url.endswith("querybatch"):
            queries = json.loads(data)["queries"]
            return json.dumps({"results": [
                {"vulns": [{"id": "GHSA-a", "modified": "m1"}]} if q["package"]["name"] == "lodash" else {}
                for q in queries]}).encode()
        if "/v1/vulns/" in url:
            return json.dumps({"id": "GHSA-a", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}}).encode()
        if "known_exploited" in url:
            return json.dumps({"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2026-01-01"}]}).encode()
        if "first.org" in url:
            return json.dumps({"data": [{"cve": "CVE-1", "epss": "0.5"}]}).encode()
        if "support.apple.com" in url:
            return APPLE.encode()
        raise AssertionError(url)
    return http


COMPONENTS = [Component("npm", "lodash", "4.17.15", ("secret-project",)), Component("PyPI", "idna", "3.0", ("x",))]


def run(tmp_path, log, **kw):
    fetch = sources.Sources(tmp_path, http=fake_http(log, **kw))
    return scan.run(fetch, COMPONENTS, [], macos="27.0.1", brew=False, now=NOW)


def test_apple_release_list():
    assert sources.parse_apple(APPLE) == [
        ("27.3.1", "https://support.apple.com/en-us/1"), ("27.0.1", sources.APPLE_URL)]


def test_scan_finds_package_and_macos(tmp_path):
    result = run(tmp_path, [])
    assert {(f.name, f.level) for f in result.findings} == {("lodash", "exploited"), ("macOS", "other")}
    assert all(v is None for v in result.sources.values())


def test_only_names_and_versions_leave_the_machine(tmp_path):
    log = []
    run(tmp_path, log)
    sent = b" ".join(d for _, d in log if d) + " ".join(u for u, _ in log).encode()
    assert b"secret-project" not in sent
    [body] = [json.loads(d) for u, d in log if u.endswith("querybatch")]
    assert body["queries"][0] == {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.15"}


def test_failed_source_is_an_error_not_a_clean_result(tmp_path):
    result = run(tmp_path, [], fail=("querybatch",))
    assert result.sources["osv"] and result.sources["apple"] is None


def test_records_are_cached_by_modified(tmp_path):
    log = []
    run(tmp_path, log)
    run(tmp_path, log)
    assert sum("/v1/vulns/" in u for u, _ in log) == 1


def test_check_sends_once_and_retries_after_failure(tmp_path):
    result = run(tmp_path, [])
    state_path = tmp_path / "state.json"
    sent, ok = [], [False]

    def send(text):
        sent.append(text)
        return ok[0]

    assert cli.notify_new(result, state_path, send, NOW, 9, "en") == 1
    ok[0] = True
    assert cli.notify_new(result, state_path, send, NOW, 9, "en") == 0
    assert cli.notify_new(result, state_path, send, NOW, 9, "en") == 0
    assert len(sent) == 2 and "lodash 4.17.15" in sent[1] and "secret-project" in sent[1]


def test_a_permanently_failing_source_does_not_repeat_the_first_report(tmp_path):
    result = run(tmp_path, [], fail=("support.apple.com",))
    sent = []
    for _ in range(3):
        cli.notify_new(result, tmp_path / "state.json", lambda t: sent.append(t) or True, NOW, 9, "en")
    assert len(sent) == 1


def test_report_lists_other_findings_once(tmp_path):
    text = cli.report(run(tmp_path, []), "en")
    assert text.count("lodash") == 1 and text.count("Other: macOS 27.0.1 (1)") == 1
