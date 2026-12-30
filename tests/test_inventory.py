import json
import plistlib

from vulnping import inventory


def names(components):
    return {(c.ecosystem, c.name, c.version, c.projects) for c in components}


def dist(site, name):
    (site / f"{name}.dist-info").mkdir(parents=True)


def test_venv_wins_over_requirements_and_local_installs_are_skipped(tmp_path):
    p = tmp_path / "bot"
    site = p / ".venv/lib/python3.15/site-packages"
    dist(site, "PyYAML-6.0.2")
    dist(site, "my_tool-0.1.0")
    (site / "my_tool-0.1.0.dist-info/direct_url.json").write_text("{}")
    (p / "requirements.txt").write_text("flask==1.0\n")
    assert names(inventory.collect([tmp_path])) == {("PyPI", "pyyaml", "6.0.2", ("bot",))}


def test_requirements_pins_and_uv_lock_without_venv(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a/requirements.txt").write_text("Flask[async]==1.0 ; python_version>'3'\nrequests>=2\n# x==1\n")
    (tmp_path / "b").mkdir()
    (tmp_path / "b/uv.lock").write_text(
        '[[package]]\nname = "idna"\nversion = "3.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "secret"\nversion = "1"\nsource = { editable = "." }\n')
    assert names(inventory.collect([tmp_path])) == {("PyPI", "flask", "1.0", ("a",)), ("PyPI", "idna", "3.0", ("b",))}


def test_package_lock_public_registry_only_and_merged_across_projects(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"name": "secret-app", "version": "1"},
        "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/l.tgz"},
        "node_modules/a/node_modules/@s/b": {"version": "2", "resolved": "https://registry.npmjs.org/@s/b/-/b.tgz"},
        "node_modules/private": {"version": "1", "resolved": "https://npm.corp.example/private.tgz"},
        "node_modules/local": {"link": True}}}
    for name in ("web", "api"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "package-lock.json").write_text(json.dumps(lock))
    assert names(inventory.collect([tmp_path], exclude={"@s/b"})) == {("npm", "lodash", "4.17.15", ("api", "web"))}


def test_broken_lock_file_is_reported_not_fatal(tmp_path):
    (tmp_path / "package-lock.json").write_text("{")
    errors = []
    assert inventory.collect([tmp_path], errors=errors) == [] and len(errors) == 1


def test_apps(tmp_path):
    contents = tmp_path / "Google Chrome.app/Contents"
    contents.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "140.0"}))
    assert names(inventory.apps(tmp_path)) == {("app", "Google Chrome", "140.0", ())}
