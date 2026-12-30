from datetime import datetime, timedelta

from vulnping import state as st
from vulnping.triage import Finding

NOW = datetime(2026, 12, 30, 10, 0)


def f(level, ids=("CVE-1",), name="lib"):
    return Finding("npm", name, "1.0", level, ids, "title")


def test_first_run_reports_everything_together():
    s = st.new()
    plan = st.plan(s, [f("severe"), f("other", ("CVE-2",))], NOW, digest_hour=9)
    assert plan.first and len(plan.urgent) == 1 and len(plan.digest) == 1


def test_nothing_is_repeated_after_commit():
    s = st.new()
    st.commit(s, st.plan(s, [f("severe")], NOW, 9), NOW)
    again = st.plan(s, [f("severe")], NOW, 9)
    assert not again.urgent and not again.digest and not again.first


def test_uncommitted_plan_is_sent_again():
    s = st.new()
    st.plan(s, [f("severe")], NOW, 9)
    assert st.plan(s, [f("severe")], NOW, 9).urgent


def test_raised_level_alerts_again_and_new_cve_alias_does_not():
    s = st.new()
    st.commit(s, st.plan(s, [f("severe", ("GHSA-a",))], NOW, 9), NOW)
    assert not st.plan(s, [f("severe", ("CVE-1", "GHSA-a"))], NOW, 9).urgent
    assert st.plan(s, [f("exploited", ("CVE-1", "GHSA-a"))], NOW, 9).urgent


def test_digest_once_a_day_after_the_hour():
    s = st.new()
    st.commit(s, st.plan(s, [], NOW, 9), NOW)
    early = NOW.replace(hour=8) + timedelta(days=1)
    assert not st.plan(s, [f("other")], early, 9).digest
    plan = st.plan(s, [f("other")], early.replace(hour=9), 9)
    assert plan.digest
    st.commit(s, plan, early.replace(hour=9))
    assert not st.plan(s, [f("other", ("CVE-9",))], early.replace(hour=12), 9).digest


def test_ack_hides_until_level_rises():
    s = st.new()
    st.ack(s, [f("severe")], "not reachable")
    assert not st.plan(s, [f("severe")], NOW, 9).urgent
    assert st.plan(s, [f("exploited")], NOW, 9).urgent


def test_source_failing_for_a_day_is_reported_once_a_day():
    s = st.new()
    st.record_sources(s, {"osv": None}, NOW)
    st.record_sources(s, {"osv": "timeout"}, NOW + timedelta(hours=2))
    assert st.plan(s, [], NOW + timedelta(hours=3), 9).stale == []
    later = NOW + timedelta(hours=27)
    plan = st.plan(s, [], later, 9)
    assert plan.stale == ["osv"]
    st.commit(s, plan, later)
    assert st.plan(s, [], later + timedelta(hours=1), 9).stale == []


def test_save_and_load(tmp_path):
    s = st.new()
    st.commit(s, st.plan(s, [f("severe")], NOW, 9), NOW)
    path = tmp_path / "deep" / "state.json"
    st.save(s, path)
    assert st.load(path) == s and st.load(tmp_path / "none.json") == st.new()
