"""Install check: parsing, lockfiles, verdicts and the Claude Code hook, with the network faked (no live calls)."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from goggles_ai import install_check as ic
from goggles_ai.install_check import NPM, PYPI, Spec

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def iso(days_ago: float) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeNet(ic.Net):
    """Answers from a dict of URL prefix -> JSON (None = 404). OSV answers from `osv` by package name."""

    def __init__(self, pages: dict, osv: dict | None = None, osv_details: dict | None = None):
        super().__init__()
        self.pages, self.osv, self.details = pages, osv or {}, osv_details or {}
        self.calls = []

    def get_json(self, url, headers=None):
        self.calls.append(url)
        if url.startswith("https://api.osv.dev/v1/vulns/"):
            return self.details.get(url.rsplit("/", 1)[1], {"summary": "a vulnerability"})
        for k in sorted(self.pages, key=len, reverse=True):
            if url == k or url.startswith(k + "?"):
                return self.pages[k]
        return None

    def post_json(self, url, payload):
        self.calls.append(url)
        return {"results": [{"vulns": [{"id": i} for i in self.osv.get(q["package"]["name"], [])]}
                            for q in payload["queries"]]}


def npm_pages(name, versions, latest=None, first=2000, downloads=5_000_000, repo=True, install=None, deprecated=None):
    """versions: list of version strings, oldest first, each published `first` days ago minus its index."""
    latest = latest or versions[-1]
    reg = {"name": name, "dist-tags": {"latest": latest},
           "versions": {v: {"version": v, **({"hasInstallScript": True} if install and v in install else {}),
                            **({"deprecated": deprecated} if deprecated and v == latest else {})} for v in versions}}
    dd = {"versions": [{"versionKey": {"version": v}, "publishedAt": iso(first - i)} for i, v in enumerate(versions)]}
    q = ic.quote(name, safe="")
    return {
        f"https://registry.npmjs.org/{ic.quote(name, safe='@').replace('/', '%2F')}": reg,
        f"https://api.deps.dev/v3/systems/npm/packages/{q}": dd,
        f"https://api.deps.dev/v3/systems/npm/packages/{q}/versions/{ic.quote(latest, safe='')}":
            {"links": [{"label": "SOURCE_REPO", "url": f"https://github.com/x/{name}"}]} if repo else {},
        f"https://api.npmjs.org/downloads/point/last-week/{ic.quote(name, safe='@').replace('/', '%2F')}": {"downloads": downloads},
    }


def pypi_pages(name, version="1.0.0", first=2000, downloads=1_000_000, wheel=True, repo=True, yanked=False):
    files = [{"packagetype": "sdist", "upload_time_iso_8601": iso(first)}]
    if wheel:
        files.append({"packagetype": "bdist_wheel", "upload_time_iso_8601": iso(first)})
    info = {"version": version, "project_urls": {"Source": f"https://github.com/x/{name}"} if repo else {},
            "yanked": yanked, "yanked_reason": "broken" if yanked else None, "classifiers": []}
    return {
        f"https://pypi.org/pypi/{name}/json": {"info": info, "urls": files, "releases": {version: files}},
        f"https://api.deps.dev/v3/systems/pypi/packages/{name}":
            {"versions": [{"versionKey": {"version": version}, "publishedAt": iso(first)}]},
        f"https://pypistats.org/api/packages/{name}/recent": {"data": {"last_week": downloads}},
    }


def check(spec, pages, **kw):
    return ic.check_package(spec, FakeNet(pages, **kw), now=NOW)


# ── Parsing ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("cmd,expected", [
    ("npm install lodash", [(NPM, "lodash", None)]),
    ("npm i -D typescript@5.4.2 @types/node", [(NPM, "typescript", "5.4.2"), (NPM, "@types/node", None)]),
    ("cd web && pnpm add react@^18 --save-exact", [(NPM, "react", None)]),
    ("yarn add left-pad", [(NPM, "left-pad", None)]),
    ("npx -y create-vite my-app", [(NPM, "create-vite", None)]),
    ("pip install requests==2.31.0 'flask[async]>=2'", [(PYPI, "requests", "2.31.0"), (PYPI, "flask", None)]),
    ("python -m pip install --upgrade Django_Rest_Framework", [(PYPI, "django-rest-framework", None)]),
    ("uv add httpx", [(PYPI, "httpx", None)]),
    ("uv pip install -U numpy pandas", [(PYPI, "numpy", None), (PYPI, "pandas", None)]),
    ("FOO=1 sudo pip3 install black", [(PYPI, "black", None)]),
    ("poetry add rich", [(PYPI, "rich", None)]),
    ("uvx ruff check .", [(PYPI, "ruff", None)]),
    ("npm install --registry https://r.example.com foo", [(NPM, "foo", None)]),
])
def test_parse_install_commands(cmd, expected):
    specs, _, _ = ic.parse_command(cmd)
    assert [(s.ecosystem, s.name, s.version) for s in specs] == expected


@pytest.mark.parametrize("cmd", ["ls -la", "npm run build", "pip list", "git commit -m 'npm install x'", "pip show requests",
                                 "echo pip install foo"])
def test_non_install_commands_are_ignored(cmd):
    # 'git commit -m ...' and 'echo ...' contain install words only inside another command's arguments
    assert not ic.is_install_command(cmd)


def test_non_registry_sources_are_flagged_not_checked():
    specs, _, _ = ic.parse_command("npm i ./local-pkg github:user/repo https://x.y/z.tgz && pip install git+https://g/x.git")
    assert len(specs) == 4 and all(s.source_note for s in specs)
    rep = ic.check_specs(specs, net=FakeNet({}))
    assert rep.verdict == "warn" and {f.code for p in rep.packages for f in p.findings} == {"non_registry"}


def test_custom_index_raises_a_warning():
    _, notes, _ = ic.parse_command("pip install -i https://evil.example/simple requests")
    assert any(n.startswith("warn:") and "evil.example" in n for n in notes)


def test_bare_installs_use_the_lockfile(tmp_path):
    (tmp_path / "package-lock.json").write_text("{}")
    _, _, locks = ic.parse_command("npm ci", cwd=tmp_path)
    assert locks == [tmp_path / "package-lock.json"]
    (tmp_path / "req.txt").write_text("requests==2.0.0\n")
    _, _, locks = ic.parse_command("pip install -r req.txt", cwd=tmp_path)
    assert locks == [tmp_path / "req.txt"]


# ── Lockfiles ────────────────────────────────────────────────────────────────

def test_package_lock(tmp_path):
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
        "node_modules/@babel/core": {"version": "7.24.0", "resolved": "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz"},
        "node_modules/a/node_modules/lodash": {"version": "3.10.1", "resolved": "https://registry.npmjs.org/lodash/-/lodash-3.10.1.tgz"},
        "packages/local": {"version": "1.0.0"},
    }}))
    got = {(s.name, s.version) for s in ic.parse_lockfile(p)}
    assert got == {("lodash", "4.17.20"), ("@babel/core", "7.24.0"), ("lodash", "3.10.1")}


def test_yarn_pnpm_requirements_uv(tmp_path):
    (tmp_path / "yarn.lock").write_text('# yarn lockfile v1\n\n"@babel/code-frame@^7.0.0":\n  version "7.24.2"\n\n'
                                        'left-pad@^1.0.0, left-pad@^1.3.0:\n  version "1.3.0"\n')
    assert {(s.name, s.version) for s in ic.parse_lockfile(tmp_path / "yarn.lock")} == \
        {("@babel/code-frame", "7.24.2"), ("left-pad", "1.3.0")}
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\npackages:\n  '@types/node@20.1.0':\n    resolution: {}\n"
                                             "  react-dom@18.2.0(react@18.2.0):\n    resolution: {}\n")
    assert {(s.name, s.version) for s in ic.parse_lockfile(tmp_path / "pnpm-lock.yaml")} == \
        {("@types/node", "20.1.0"), ("react-dom", "18.2.0")}
    (tmp_path / "requirements.txt").write_text("# pinned\nRequests==2.31.0  # http\n-e .\nflask>=2\n")
    assert {(s.name, s.version) for s in ic.parse_lockfile(tmp_path / "requirements.txt")} == \
        {("requests", "2.31.0"), ("flask", None)}
    (tmp_path / "uv.lock").write_text('version = 1\n[[package]]\nname = "idna"\nversion = "3.7"\n'
                                      '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n')
    assert [(s.name, s.version) for s in ic.parse_lockfile(tmp_path / "uv.lock")] == [("idna", "3.7")]


def test_lockfile_mode_uses_osv_and_typosquats_only(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("requests==2.19.0\ncolourama==0.1.0\nevilpkg==1.0\n")
    net = FakeNet({}, osv={"requests": ["GHSA-aaaa"], "evilpkg": ["MAL-2024-1"]})
    rep = ic.check_lockfile(p, net=net)
    v = {p.spec.name: p.verdict for p in rep.packages}
    assert v == {"requests": "warn", "colourama": "warn", "evilpkg": "block"}
    assert rep.verdict == "block"
    assert sum("querybatch" in c for c in net.calls) == 1          # one batched OSV call for the tree


# ── Verdicts on known-bad examples (shapes of real incidents) ─────────────────

def test_osv_malware_entry_blocks():
    rep = check(Spec(NPM, "evilpkg"), npm_pages("evilpkg", ["1.0.0"]), osv={"evilpkg": ["MAL-2025-1234"]},
                osv_details={"MAL-2025-1234": {"summary": "Malicious code in evilpkg (npm)"}})
    assert rep.verdict == "block" and rep.findings[0].code == "malware"


def test_github_malware_advisory_blocks():
    # GitHub files some malware as GHSA, e.g. GHSA-pjwm-rvh2-c87w "Embedded malware in ua-parser-js"
    rep = check(Spec(NPM, "ua-parser-js", "0.7.29"), npm_pages("ua-parser-js", ["0.7.28", "0.7.29"]),
                osv={"ua-parser-js": ["GHSA-pjwm-rvh2-c87w"]},
                osv_details={"GHSA-pjwm-rvh2-c87w": {"summary": "Embedded malware in ua-parser-js"}})
    assert rep.verdict == "block" and "malware" in [f.code for f in rep.findings]


def test_npm_security_placeholder_blocks():
    rep = check(Spec(NPM, "crossenv"), npm_pages("crossenv", ["0.0.2-security"], downloads=2000))
    assert rep.verdict == "block" and any(f.code == "malware_removed" for f in rep.findings)


def test_missing_package_blocks_with_squat_hint():
    rep = check(Spec(PYPI, "reqeusts"), {})
    assert rep.verdict == "block" and "requests" in rep.findings[0].message


def test_typosquat_with_few_downloads_blocks():
    rep = check(Spec(NPM, "expresss"), npm_pages("expresss", ["0.0.0"], downloads=851, repo=False))
    assert rep.verdict == "block" and any(f.code == "typosquat" and "express" in f.message for f in rep.findings)


def test_separator_squat_is_caught():
    assert ic.typosquat_of(NPM, "crossenv") == "cross-env"
    assert ic.typosquat_of(PYPI, "python-requests") == "requests"


def test_popular_names_are_never_squats():
    for eco in (NPM, PYPI):
        assert all(ic.typosquat_of(eco, n) is None for n in ic.popular(eco)[:300])


def test_vulnerable_version_warns():
    rep = check(Spec(NPM, "lodash", "4.17.20"), npm_pages("lodash", ["4.17.20", "4.17.21"]),
                osv={"lodash": ["GHSA-35jh-r3h4-6jhm"]})
    assert rep.verdict == "warn" and rep.version == "4.17.20"


def test_brand_new_package_warns():
    rep = check(Spec(PYPI, "shiny-new-tool"), pypi_pages("shiny-new-tool", first=3, downloads=40))
    codes = {f.code for f in rep.findings}
    assert rep.verdict == "warn" and {"new_package", "few_downloads"} <= codes


def test_install_script_added_in_new_version_warns():
    rep = check(Spec(NPM, "some-lib"), npm_pages("some-lib", ["1.0.0", "1.0.1", "1.0.2", "1.0.3"], install={"1.0.3"}))
    assert rep.verdict == "warn" and any(f.code == "install_script_added" for f in rep.findings)


def test_long_standing_install_script_is_only_a_note():
    rep = check(Spec(NPM, "esbuild-like"), npm_pages("esbuild-like", ["1.0.0", "1.0.1"], install={"1.0.0", "1.0.1"}))
    assert rep.verdict == "allow" and [f.code for f in rep.findings] == ["install_script"]


def test_deprecated_and_yanked_warn():
    assert check(Spec(NPM, "left-pad"), npm_pages("left-pad", ["1.3.0"], deprecated="use padStart")).verdict == "warn"
    assert check(Spec(PYPI, "oldthing"), pypi_pages("oldthing", yanked=True)).verdict == "warn"


def test_two_notes_make_a_warning():
    rep = check(Spec(PYPI, "quiet-lib"), pypi_pages("quiet-lib", downloads=500, wheel=False))
    assert {f.code for f in rep.findings} == {"low_downloads", "builds_from_source"} and rep.verdict == "warn"


def test_healthy_package_is_allowed():
    assert check(Spec(PYPI, "requests"), pypi_pages("requests")).verdict == "allow"
    assert check(Spec(NPM, "react"), npm_pages("react", ["18.2.0", "18.3.1"])).verdict == "allow"


def test_network_failure_warns_instead_of_allowing():
    class Down(FakeNet):
        def get_json(self, url, headers=None):
            raise ic.requests.ConnectionError("offline")
    rep = ic.check_package(Spec(NPM, "react"), Down({}), now=NOW)
    assert rep.verdict == "warn" and rep.findings[0].code == "check_failed"


# ── Alerts and hook ──────────────────────────────────────────────────────────

def test_alerts_go_through_the_same_handlers(monkeypatch):
    monkeypatch.setattr(ic, "Net", lambda: FakeNet({}))
    got = []
    rep = ic.check_command("pip install reqeusts", on_alert=got.append)
    assert rep.verdict == "block" and len(got) == 1
    a = got[0]
    assert a.kind == "risky package install" and a.action == "block" and a.findings[0].type == "risky_package"
    assert "risky package install" in str(a) and a.to_dict()["kind"] == "risky package install"


def test_hook_denies_block_asks_warn_and_ignores_the_rest(monkeypatch):
    pages = npm_pages("left-pad", ["1.3.0"], deprecated="use padStart")
    monkeypatch.setattr(ic, "Net", lambda: FakeNet(pages))
    ev = lambda c: {"tool_name": "Bash", "tool_input": {"command": c}, "cwd": "."}  # noqa: E731
    code, out, _ = ic.claude_code_hook(ev("npm install nosuchpkg-zzz"))
    assert code == 0 and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    code, out, _ = ic.claude_code_hook(ev("npm install left-pad"))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    _, out, _ = ic.claude_code_hook(ev("npm install left-pad"), block_on_warn=True)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert ic.claude_code_hook(ev("ls -la")) == (0, None, "")
    assert ic.claude_code_hook({"tool_name": "Read", "tool_input": {"file_path": "x"}}) == (0, None, "")


def test_cli_exit_codes(monkeypatch, capsys):
    from goggles_ai import cli

    monkeypatch.setattr(ic, "Net", lambda: FakeNet({}))
    assert cli.main(["check-install", "pip install reqeusts"]) == 2
    out = capsys.readouterr()
    assert "BLOCK" in out.out + out.err


def test_popular_lists_are_bundled():
    assert len(ic.popular(NPM)) >= 1000 and len(ic.popular(PYPI)) >= 1000
    assert "lodash" in ic.popular(NPM) and "requests" in ic.popular(PYPI)
    assert (Path(ic.__file__).parent / "data" / "popular_npm.txt").is_file()
