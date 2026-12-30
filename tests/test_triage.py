from vulnping import triage
from vulnping.triage import Component


def rec(id, severity=None, aliases=(), cwes=(), fixed=None, name="lodash", eco="npm"):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    spec = {"severity": severity, "cwe_ids": list(cwes)} if severity or cwes else {}
    return {"id": id, "aliases": list(aliases), "summary": f"bug {id}", "database_specific": spec,
            "affected": [{"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "SEMVER", "events": events}]}]}


LODASH = Component("npm", "lodash", "4.17.15", ("web",))


def find(records, kev=(), epss=None):
    return triage.package_findings(LODASH, records, set(kev), epss or {})


def test_kev_is_exploited_even_if_low():
    [f] = find([rec("GHSA-a", "LOW", ["CVE-1"])], kev=["CVE-1"])
    assert f.level == "exploited"


def test_mal_id_or_cwe506_is_malware():
    assert find([rec("MAL-1")])[0].level == "malware"
    assert find([rec("GHSA-a", cwes=["CWE-506"])])[0].level == "malware"


def test_severe_thresholds():
    assert find([rec("GHSA-a", "CRITICAL")])[0].level == "severe"
    assert find([rec("GHSA-a", "HIGH", ["CVE-1"])], epss={"CVE-1": 0.10})[0].level == "severe"
    assert find([rec("GHSA-a", "HIGH", ["CVE-1"])], epss={"CVE-1": 0.09})[0].level == "other"
    assert find([rec("GHSA-a")])[0].level == "other"


def test_records_sharing_an_alias_become_one_finding():
    [f] = find([rec("PYSEC-1", aliases=["CVE-1"]), rec("GHSA-a", "CRITICAL", ["CVE-1"])])
    assert f.level == "severe" and set(f.ids) == {"PYSEC-1", "GHSA-a", "CVE-1"}
    assert f.ids[0] == "CVE-1"


def test_withdrawn_records_are_ignored():
    assert find([rec("GHSA-a", "CRITICAL") | {"withdrawn": "2026-01-01T00:00:00Z"}]) == []


def test_fix_is_smallest_fixed_version_above_current():
    [f] = find([rec("GHSA-a", "HIGH", fixed="4.17.21"), rec("GHSA-b", aliases=["GHSA-a"], fixed="3.0.0")])
    assert f.fix == "4.17.21"


def test_version_order():
    assert triage.version_key("27.0.1") < triage.version_key("27.3.1")
    assert triage.version_key("9.0") == triage.version_key("9.0.0")
    assert triage.version_key("1.0.0rc1") < triage.version_key("1.0.0")


def test_macos_missing_updates():
    releases = [("27.3.1", "u1"), ("27.3", "u2"), ("26.7.5", "u3")]
    assert triage.missing_macos("27.0.1", releases) == [("27.3.1", "u1"), ("27.3", "u2")]
    assert triage.missing_macos("27.3.1", releases) == []


def test_macos_level_depends_on_exploitation():
    missing = [("27.3.1", "u1")]
    assert triage.macos_finding("27.0.1", missing, {"u1": "Fixed CVE-2026-1."}, set()).level == "other"
    assert triage.macos_finding("27.0.1", missing, {"u1": "may have been actively exploited"}, set()).level == "exploited"
    assert triage.macos_finding("27.0.1", missing, {"u1": "CVE-2026-1"}, {"CVE-2026-1"}).level == "exploited"
    assert triage.macos_finding("27.3.1", [], {}, set()) is None


def test_app_matches_recent_kev_only_and_says_check():
    kev = [{"cveID": "CVE-1", "vendorProject": "Google", "product": "Chromium V8", "dateAdded": "2026-12-20"},
           {"cveID": "CVE-2", "vendorProject": "Google", "product": "Chromium", "dateAdded": "2026-01-01"}]
    apps = [Component("app", "Google Chrome", "140.0", ())]
    [f] = triage.app_findings(apps, kev, since="2026-09-30")
    assert f.ids == ("CVE-1",) and f.level == "exploited" and f.unconfirmed


def test_brew_findings():
    data = {"findings": [{"formula": "ffmpeg", "version": "9.0.2", "vulnerabilities": [
        {"id": "CVE-1", "severity": "HIGH", "summary": None, "aliases": []}]}]}
    [f] = triage.brew_findings(data, set(), {"CVE-1": 0.5})
    assert f.level == "severe" and f.ecosystem == "Homebrew" and f.fix == ""
