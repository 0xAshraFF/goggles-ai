"""Install check: look at packages before an agent installs them.

When an agent runs `npm install x`, `pip install y`, `uv add z` and the like, this parses the packages and checks
each one against public data, without installing, downloading or running anything:

  - OSV (api.osv.dev): known malware (MAL- entries) and known vulnerabilities in the version that would install
  - the registry (registry.npmjs.org, pypi.org) and deps.dev: does the package exist, how old is it and the
    version, is it deprecated or yanked, does it run install scripts, does it name a source repository
  - download counts (api.npmjs.org, pypistats.org)
  - a local list of the most-downloaded names (goggles_ai/data/popular_*.txt), for typosquats

The verdict is allow, warn or block, with reasons, and alerts go through the same handlers as scans
(`goggles_ai.alerts`). Network calls go only to the public APIs above; nothing costs money.

    from goggles_ai.install_check import check_command, check_lockfile
    report = check_command("npm install expresss")
    report.verdict      # "block"
    report.reasons()    # ["expresss: no such package on npm ...", ...]

    goggles-ai check-install "pip install reqeusts"
    goggles-ai check-install --lockfile package-lock.json
    goggles-ai hook claude-code        # Claude Code PreToolUse hook: reads the tool call as JSON on stdin
"""

from __future__ import annotations

import json
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Callable, Iterable, Optional
from urllib.parse import quote

import requests

NPM, PYPI = "npm", "PyPI"
TIMEOUT = 15.0
USER_AGENT = "goggles-ai-install-check (+https://github.com/0xAshraFF/goggles-ai)"

# Thresholds. Chosen up front from what install-time attacks look like, not fitted to the evaluation sets.
NEW_PACKAGE_DAYS = 14          # first release younger than this: warn
YOUNG_PACKAGE_DAYS = 90        # younger than this: note
NEW_VERSION_HOURS = 72         # the version that would install was published this recently: note
FEW_DOWNLOADS = 50             # weekly downloads below this: warn
LOW_DOWNLOADS = 1000           # below this: note; a typosquat below this blocks
SQUAT_TARGETS = 1000           # one-typo squats are looked for against the top N names
SEPARATOR_TARGETS = 5000       # separator or affix squats (crossenv, python-requests) against the whole list
SQUAT_MIN_LEN = 5              # shorter names collide too often to judge

ALLOW, WARN, BLOCK = "allow", "warn", "block"
_RANK = {ALLOW: 0, WARN: 1, BLOCK: 2}


# ── Data ──────────────────────────────────────────────────────────────────────

@dataclass
class Spec:
    ecosystem: str              # npm | PyPI
    name: str
    version: Optional[str] = None   # exact version if pinned, else None (the latest is checked)
    raw: str = ""
    source_note: Optional[str] = None   # set when the spec isn't a plain registry name (path, git, URL)


@dataclass
class Finding:
    level: str                  # block | warn | note
    code: str                   # malware, not_found, typosquat, vulnerable, deprecated, new_package, ...
    message: str


@dataclass
class PackageReport:
    spec: Spec
    version: Optional[str] = None   # the version that was checked
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        levels = [f.level for f in self.findings]
        if BLOCK in levels:
            return BLOCK
        if WARN in levels or levels.count("note") >= 2:
            return WARN
        return ALLOW

    @property
    def label(self) -> str:
        return f"{self.spec.name}@{self.version}" if self.version else self.spec.name


@dataclass
class InstallReport:
    command: str
    packages: list[PackageReport] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)      # about the command itself (custom index, no packages, ...)
    seconds: float = 0.0

    @property
    def verdict(self) -> str:
        v = ALLOW
        for p in self.packages:
            if _RANK[p.verdict] > _RANK[v]:
                v = p.verdict
        if v == ALLOW and self.notes and any(n.startswith("warn:") for n in self.notes):
            v = WARN
        return v

    def reasons(self, include_notes: bool = False) -> list[str]:
        out = [n.split(":", 1)[1].strip() for n in self.notes if n.startswith("warn:")]
        for p in self.packages:
            for f in p.findings:
                if f.level != "note" or include_notes or p.verdict != ALLOW:
                    out.append(f"{p.label} ({p.spec.ecosystem}): {f.message}")
        return out

    def to_dict(self) -> dict:
        return {
            "command": self.command,
            "verdict": self.verdict,
            "seconds": round(self.seconds, 2),
            "notes": self.notes,
            "packages": [
                {"ecosystem": p.spec.ecosystem, "name": p.spec.name, "version": p.version, "verdict": p.verdict,
                 "findings": [f.__dict__ for f in p.findings]}
                for p in self.packages
            ],
        }

    def summary(self) -> str:
        bad = [p for p in self.packages if p.verdict != ALLOW]
        if not bad:
            return f"{len(self.packages)} package(s) checked, nothing found"
        return f"{self.verdict.upper()}: " + "; ".join(
            f"{p.label}: " + ", ".join(f.code for f in p.findings if f.level != "note" or p.verdict != ALLOW)
            for p in bad[:5]
        )


# ── Parsing commands ──────────────────────────────────────────────────────────

_SPLIT = re.compile(r"&&|\|\||;|\||\n")
_NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add"}
_NPM_VALUE_FLAGS = {"--registry", "--prefix", "-w", "--workspace", "--tag", "--cache", "--userconfig", "-C", "--dir",
                    "--filter", "--omit", "--include", "--loglevel"}
_PIP_VALUE_FLAGS = {"-i", "--index-url", "--extra-index-url", "-c", "--constraint", "-t", "--target", "--prefix",
                    "--root", "-f", "--find-links", "--platform", "--python-version", "--implementation", "--abi",
                    "--src", "--progress-bar", "--trusted-host", "--python", "-p", "--group", "--extra",
                    "--with", "--index", "--default-index", "--upgrade-package", "-P", "--optional"}


def _words(segment: str) -> list[str]:
    try:
        w = shlex.split(segment, posix=True)
    except ValueError:
        w = segment.split()
    while w and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w[0]) or w[0] in {"sudo", "env", "time", "command", "exec"}):
        w = w[1:]
    return w


def _exe(word: str) -> str:
    base = re.split(r"[\\/]", word)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)


def parse_command(command: str, cwd: Optional[Path] = None) -> tuple[list[Spec], list[str], list[Path]]:
    """Find package installs in a shell command.

    Returns (specs, notes, lockfiles): the named packages, notes about the command (prefixed "warn:" when they
    should raise the verdict), and lockfiles that a bare `npm ci` / `pip install -r` would install from."""
    specs: list[Spec] = []
    notes: list[str] = []
    locks: list[Path] = []
    cwd = cwd or Path.cwd()
    for segment in _SPLIT.split(command):
        w = _words(segment.strip())
        if not w:
            continue
        exe = _exe(w[0])
        args = w[1:]
        # python -m pip / py -m pip / python3 -m uv
        if exe.startswith("python") or exe == "py":
            if len(args) >= 2 and args[0] == "-m":
                exe, args = args[1], args[2:]
            else:
                continue
        if exe in {"npm", "pnpm", "yarn", "bun"}:
            sub = args[0] if args else ""
            if exe == "yarn" and (not args or sub == "install"):
                _lock(cwd, ["yarn.lock", "package-lock.json"], locks, notes)
                continue
            if sub in {"ci"} or (sub in _NPM_INSTALL and not _positional(args[1:], _NPM_VALUE_FLAGS)):
                _lock(cwd, ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json"], locks, notes)
                continue
            if sub in _NPM_INSTALL:
                _registry_flag(args, notes)
                specs += [_npm_spec(a) for a in _positional(args[1:], _NPM_VALUE_FLAGS)]
            elif sub in {"dlx", "x"} or (exe == "npm" and sub in {"exec", "x"}):
                specs += [_npm_spec(a) for a in _positional(args[1:], _NPM_VALUE_FLAGS)[:1]]
        elif exe in {"npx", "bunx", "pnpx"}:
            pos = _positional([a for a in args if a not in {"-y", "--yes"}], _NPM_VALUE_FLAGS | {"-p", "--package"})
            pk = [args[i + 1] for i, a in enumerate(args[:-1]) if a in {"-p", "--package"}]
            specs += [_npm_spec(a) for a in (pk or pos[:1])]
        elif exe in {"pip", "pip3"} or re.fullmatch(r"pip3\.\d+", exe):
            if args and args[0] in {"install", "download"}:
                specs += _pip_args(args[1:], cwd, notes, locks)
        elif exe == "uv":
            if args[:2] == ["pip", "install"]:
                specs += _pip_args(args[2:], cwd, notes, locks)
            elif args[:1] == ["add"]:
                specs += _pip_args(args[1:], cwd, notes, locks)
            elif args[:1] == ["sync"]:
                _lock(cwd, ["uv.lock"], locks, notes)
            elif args[:2] == ["tool", "install"] or args[:2] == ["tool", "run"]:
                specs += _pip_args(args[2:], cwd, notes, locks)[:1]
        elif exe in {"uvx", "pipx"}:
            rest = args[1:] if exe == "pipx" and args[:1] in (["install"], ["run"]) else args
            if exe == "pipx" and args[:1] not in (["install"], ["run"]):
                continue
            specs += _pip_args(rest, cwd, notes, locks)[:1]
        elif exe == "poetry" and args[:1] == ["add"]:
            specs += _pip_args(args[1:], cwd, notes, locks)
        elif exe == "poetry" and args[:1] == ["install"]:
            _lock(cwd, ["poetry.lock"], locks, notes)
    return specs, notes, locks


def is_install_command(command: str) -> bool:
    specs, notes, locks = parse_command(command)
    return bool(specs or locks or notes)


def _positional(args: list[str], value_flags: set[str]) -> list[str]:
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in value_flags:
            skip = True
            continue
        if a.startswith("-"):
            continue
        out.append(a)
    return out


def _registry_flag(args: list[str], notes: list[str]) -> None:
    for i, a in enumerate(args):
        if a == "--registry" or a.startswith("--registry="):
            url = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "?")
            notes.append(f"warn: installs from a custom registry ({url}); public metadata may not match")


def _lock(cwd: Path, names: list[str], locks: list[Path], notes: list[str]) -> None:
    for n in names:
        p = cwd / n
        if p.is_file():
            locks.append(p)
            return
    notes.append(f"installs from the project manifest; no lockfile found ({', '.join(names)})")


_NON_REGISTRY = re.compile(r"^(\.{0,2}/|~|[A-Za-z]:\\|file:|git[+:]|https?:|github:|gitlab:|bitbucket:|link:|workspace:)")


def _npm_spec(arg: str) -> Spec:
    if _NON_REGISTRY.match(arg) or (re.fullmatch(r"[\w.-]+/[\w.-]+(#.*)?", arg) and not arg.startswith("@")) \
            or arg.endswith((".tgz", ".tar.gz")):
        return Spec(NPM, arg, raw=arg, source_note="installs from outside the npm registry (path, git or URL); not checked")
    name, _, ver = arg[1:].partition("@") if arg.startswith("@") else arg.partition("@")
    if arg.startswith("@"):
        name = "@" + name
    if ver.startswith("npm:"):         # alias: foo@npm:bar@1.0
        return _npm_spec(ver[4:])
    exact = ver if re.fullmatch(r"\d+\.\d+\.\d+(-[\w.]+)?", ver or "") else None
    return Spec(NPM, name.lower(), exact, raw=arg)


def _pip_args(args: list[str], cwd: Path, notes: list[str], locks: list[Path]) -> list[Spec]:
    out: list[Spec] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in {"-r", "--requirement", "--requirements"} and i + 1 < len(args):
            p = (cwd / args[i + 1])
            if p.is_file():
                locks.append(p)
            else:
                notes.append(f"requirements file not found: {args[i + 1]}")
            i += 2
            continue
        if a.startswith(("-r", "--requirement=")) and len(a) > 2 and not a.startswith("--r"):
            p = cwd / a.split("=", 1)[-1].removeprefix("-r")
            if p.is_file():
                locks.append(p)
            i += 1
            continue
        if a in {"-e", "--editable"}:
            i += 2
            continue
        if a in {"-i", "--index-url", "--extra-index-url", "--index", "--default-index"} or \
                a.startswith(("--index-url=", "--extra-index-url=", "--index=", "--default-index=")):
            url = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "?")
            notes.append(f"warn: installs from a custom package index ({url}); public metadata may not match")
            i += 1 if "=" in a else 2
            continue
        if a in _PIP_VALUE_FLAGS:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        out.append(_pip_spec(a))
        i += 1
    return out


def _pip_spec(arg: str) -> Spec:
    if _NON_REGISTRY.match(arg) or arg.endswith((".whl", ".tar.gz", ".zip")) or " @ " in arg:
        return Spec(PYPI, arg, raw=arg, source_note="installs from outside PyPI (path, git or URL); not checked")
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", arg)
    if not m:
        return Spec(PYPI, arg, raw=arg, source_note="could not read this requirement; not checked")
    name, rest = m.group(1), m.group(3)
    exact = None
    em = re.fullmatch(r"===?\s*([0-9][\w.+!-]*)\s*(;.*)?", rest.strip())
    if em:
        exact = em.group(1)
    return Spec(PYPI, pep503(name), exact, raw=arg)


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ── Lockfiles ─────────────────────────────────────────────────────────────────

def parse_lockfile(path: Path) -> list[Spec]:
    """Every (name, version) pinned in a lockfile. Supports package-lock.json / npm-shrinkwrap.json, yarn.lock (v1
    and berry), pnpm-lock.yaml, requirements*.txt (pinned lines), poetry.lock and uv.lock."""
    name = path.name.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    out: dict[tuple, Spec] = {}

    def add(eco, n, v):
        if n and not n.startswith((".", "/")):
            n = pep503(n) if eco == PYPI else n
            out.setdefault((eco, n, v), Spec(eco, n, v, raw=f"{n}@{v}" if v else n))

    if name in {"package-lock.json", "npm-shrinkwrap.json"}:
        data = json.loads(text)
        for key, meta in (data.get("packages") or {}).items():
            if not key or meta.get("link") or "node_modules/" not in key:
                continue
            resolved = str(meta.get("resolved") or "")
            if resolved and not resolved.startswith("https://registry.npmjs.org/") and "registry" not in resolved:
                continue
            add(NPM, meta.get("name") or key.rsplit("node_modules/", 1)[-1], meta.get("version"))
        for n, meta in (data.get("dependencies") or {}).items():     # lockfile v1
            if isinstance(meta, dict) and meta.get("version") and not data.get("packages"):
                add(NPM, n, meta["version"])
    elif name == "yarn.lock":
        for block in re.split(r"\n(?=\S)", text):
            head = block.split("\n", 1)[0]
            vm = re.search(r'^\s+version:?\s+"?([^"\s]+)"?', block, flags=re.M)
            if not vm or head.startswith("#") or "__metadata" in head:
                continue
            first = head.strip().rstrip(":").split(",")[0].strip().strip('"')
            n = first[:first.rindex("@")] if first.rindex("@") > 0 else first
            n = n.split("@npm:")[0]
            if "@patch:" in first or "@workspace:" in first or "@file:" in first or "@link:" in first:
                continue
            add(NPM, n, vm.group(1))
    elif name == "pnpm-lock.yaml":
        import yaml

        data = yaml.safe_load(text) or {}
        for key in (data.get("packages") or {}):
            k = str(key).lstrip("/")
            k = re.sub(r"\(.*$", "", k)
            at = k.find("@", 1) if k.startswith("@") else k.find("@")
            if at > 0:
                add(NPM, k[:at], k[at + 1:])
            else:                                   # pnpm v5: /name/1.0.0
                parts = k.rsplit("/", 1)
                if len(parts) == 2:
                    add(NPM, parts[0], parts[1])
    elif name in {"poetry.lock", "uv.lock"}:
        import tomllib

        data = tomllib.loads(text)
        for pkg in data.get("package", []):
            src = pkg.get("source") or {}
            if isinstance(src, dict) and (src.get("editable") or src.get("virtual") or src.get("directory")
                                          or src.get("path") or src.get("git")):
                continue
            add(PYPI, pkg.get("name"), pkg.get("version"))
    elif name.endswith(".txt") or name.endswith(".in"):
        for line in text.splitlines():
            line = line.split(" #", 1)[0].strip()
            if not line or line.startswith(("#", "-")):
                continue
            s = _pip_spec(line)
            if not s.source_note:
                add(PYPI, s.name, s.version)
    else:
        raise ValueError(f"unsupported lockfile: {path.name}")
    return list(out.values())


# ── Network ───────────────────────────────────────────────────────────────────

class Net:
    """Small wrapper so tests can swap the transport and so one run reuses a session and caches answers."""

    def __init__(self, session: Optional[requests.Session] = None, timeout: float = TIMEOUT):
        self.s = session or requests.Session()
        self.s.headers.setdefault("User-Agent", USER_AGENT)
        self.timeout = timeout
        self._cache: dict = {}

    def get_json(self, url: str, headers: Optional[dict] = None):
        """Returns parsed JSON, None for 404, or raises for other failures."""
        if url in self._cache:
            return self._cache[url]
        for attempt in range(3):
            r = self.s.get(url, headers=headers or {}, timeout=self.timeout)
            if r.status_code == 429 and attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            break
        if r.status_code == 404:
            self._cache[url] = None
            return None
        r.raise_for_status()
        self._cache[url] = r.json()
        return self._cache[url]

    def post_json(self, url: str, payload: dict):
        r = self.s.post(url, json=payload, timeout=self.timeout)
        r.raise_for_status()
        return r.json()


def osv_query(net: Net, specs: list[tuple[str, str, Optional[str]]]) -> list[list[str]]:
    """Vulnerability ids for each (ecosystem, name, version). version None = any version."""
    out: list[list[str]] = []
    for i in range(0, len(specs), 1000):
        chunk = specs[i:i + 1000]
        queries = []
        for eco, n, v in chunk:
            q = {"package": {"name": n, "ecosystem": eco}}
            if v:
                q["version"] = v
            queries.append(q)
        data = net.post_json("https://api.osv.dev/v1/querybatch", {"queries": queries})
        for res in data.get("results", []):
            ids = [v["id"] for v in (res.get("vulns") or [])]
            out.append(ids)
    return out


_MALWARE_TEXT = re.compile(r"\bmalware\b|\bmalicious (code|package|version)|embedded malicious|compromised", re.I)


def split_malware(net: Net, ids: list[str]) -> tuple[list[str], list[str]]:
    """(malware ids, other vulnerability ids). MAL- entries are malware; so are GitHub advisories whose summary
    says the package is malware (GitHub files those as GHSA, e.g. crossenv)."""
    mal, vul = [], []
    for i in ids:
        if i.startswith("MAL-"):
            mal.append(i)
        elif i.startswith("GHSA-") and _MALWARE_TEXT.search(_osv_summary(net, i)):
            mal.append(i)
        else:
            vul.append(i)
    return mal, vul


def _osv_summary(net: Net, vid: str) -> str:
    try:
        d = net.get_json(f"https://api.osv.dev/v1/vulns/{quote(vid)}") or {}
    except requests.RequestException:
        return vid
    s = (d.get("summary") or d.get("details") or "").strip().split("\n")[0]
    return f"{vid}: {s[:120]}" if s else vid


def _parse_time(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _days(t: Optional[datetime], now: datetime) -> Optional[float]:
    return None if t is None else (now - t).total_seconds() / 86400


@dataclass
class Meta:
    exists: bool
    version: Optional[str] = None
    first_published: Optional[datetime] = None
    version_published: Optional[datetime] = None
    deprecated: Optional[str] = None
    yanked: Optional[str] = None
    install_script: Optional[bool] = None
    install_script_new: bool = False
    sdist_only: bool = False
    repo: Optional[str] = None
    weekly_downloads: Optional[int] = None
    version_missing: bool = False


def npm_meta(net: Net, name: str, version: Optional[str]) -> Meta:
    enc = quote(name, safe="@")
    enc = enc.replace("/", "%2F")
    doc = net.get_json(f"https://registry.npmjs.org/{enc}", headers={"Accept": "application/vnd.npm.install-v1+json"})
    if doc is None or not doc.get("versions"):
        return Meta(exists=False)
    versions = doc["versions"]
    v = version or (doc.get("dist-tags") or {}).get("latest") or list(versions)[-1]
    m = Meta(exists=True, version=v)
    if v not in versions:
        m.version_missing = True
        return m
    vd = versions[v]
    m.deprecated = vd.get("deprecated") or None
    m.install_script = bool(vd.get("hasInstallScript"))
    if m.install_script:
        keys = list(versions)
        idx = keys.index(v)
        prev = [k for k in keys[:idx] if not re.search(r"-", k)][-3:]
        m.install_script_new = bool(prev) and not any(versions[k].get("hasInstallScript") for k in prev)
    dd = net.get_json(f"https://api.deps.dev/v3/systems/npm/packages/{quote(name, safe='')}")
    _deps_dev_times(dd, v, m)
    try:
        dv = net.get_json(f"https://api.deps.dev/v3/systems/npm/packages/{quote(name, safe='')}/versions/{quote(v, safe='')}")
        m.repo = _deps_dev_repo(dv)
    except requests.RequestException:
        pass
    try:
        dl = net.get_json(f"https://api.npmjs.org/downloads/point/last-week/{enc}")
        if dl and "downloads" in dl:
            m.weekly_downloads = int(dl["downloads"])
    except requests.RequestException:
        pass
    return m


def pypi_meta(net: Net, name: str, version: Optional[str]) -> Meta:
    doc = net.get_json(f"https://pypi.org/pypi/{quote(name)}/json")
    if doc is None:
        return Meta(exists=False)
    info = doc.get("info") or {}
    v = version or info.get("version")
    m = Meta(exists=True, version=v)
    if version and version != info.get("version"):
        vdoc = net.get_json(f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json")
        if vdoc is None:
            m.version_missing = True
            return m
        info, files = vdoc.get("info") or {}, vdoc.get("urls") or []
    else:
        files = doc.get("urls") or []
    if info.get("yanked"):
        m.yanked = info.get("yanked_reason") or "yanked"
    if files:
        m.sdist_only = not any(f.get("packagetype") == "bdist_wheel" for f in files)
        times = [_parse_time(f.get("upload_time_iso_8601")) for f in files]
        times = [t for t in times if t]
        m.version_published = min(times) if times else None
    urls = {**(info.get("project_urls") or {})}
    if info.get("home_page"):
        urls["Homepage"] = info["home_page"]
    for u in urls.values():
        if u and re.search(r"github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|sr\.ht|sourceforge", str(u)):
            m.repo = str(u)
            break
    cls = " ".join(info.get("classifiers") or [])
    if "Development Status :: 7 - Inactive" in cls:
        m.deprecated = "marked Inactive on PyPI"
    try:
        dd = net.get_json(f"https://api.deps.dev/v3/systems/pypi/packages/{quote(name, safe='')}")
        _deps_dev_times(dd, v, m, keep_version_time=True)
    except requests.RequestException:
        pass
    if m.first_published is None:
        rel = doc.get("releases") or {}
        ts = [_parse_time(f.get("upload_time_iso_8601")) for fs in rel.values() for f in fs]
        ts = [t for t in ts if t]
        m.first_published = min(ts) if ts else m.version_published
    try:
        dl = net.get_json(f"https://pypistats.org/api/packages/{quote(name)}/recent")
        if dl and "data" in dl:
            m.weekly_downloads = int(dl["data"].get("last_week") or 0)
    except requests.RequestException:
        pass
    return m


def _deps_dev_times(dd, v, m: Meta, keep_version_time: bool = False) -> None:
    if not dd:
        return
    ts = []
    for ver in dd.get("versions") or []:
        t = _parse_time(ver.get("publishedAt"))
        if t:
            ts.append(t)
        if ver.get("versionKey", {}).get("version") == v:
            if t and not (keep_version_time and m.version_published):
                m.version_published = t
            if ver.get("isDeprecated") and not m.deprecated:
                m.deprecated = ver.get("deprecatedReason") or "deprecated"
    if ts:
        m.first_published = min(ts)


def _deps_dev_repo(dv) -> Optional[str]:
    if not dv:
        return None
    for link in dv.get("links") or []:
        if link.get("label") == "SOURCE_REPO":
            return link.get("url")
    for p in dv.get("relatedProjects") or []:
        if p.get("projectKey", {}).get("id"):
            return p["projectKey"]["id"]
    return None


# ── Typosquats ────────────────────────────────────────────────────────────────

_DATA = Path(__file__).resolve().parent / "data"


@lru_cache(maxsize=4)
def popular(ecosystem: str) -> tuple[str, ...]:
    f = _DATA / ("popular_npm.txt" if ecosystem == NPM else "popular_pypi.txt")
    if not f.is_file():
        return ()
    names = [l.strip() for l in f.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    return tuple(pep503(n) if ecosystem == PYPI else n.lower() for n in names)


@lru_cache(maxsize=4)
def _popular_set(ecosystem: str) -> frozenset:
    return frozenset(popular(ecosystem))


def _dl1(a: str, b: str) -> bool:
    """True if a and b differ by exactly one edit: insert, delete, substitute or swap two neighbours."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


_SQUAT_AFFIXES = ("python-", "py-", "python3-", "-python", "-py", "-js", "node-", "-node", "js-", "-lib", "lib-")


def typosquat_of(ecosystem: str, name: str) -> Optional[str]:
    """The popular name this one imitates, or None. Never flags a name that is itself on the popular list."""
    n = name.lower()
    if ecosystem == PYPI:
        n = pep503(n)
    if n in _popular_set(ecosystem):
        return None
    scope, _, bare = n.rpartition("/") if n.startswith("@") else ("", "", n)
    flat = re.sub(r"[-_.]", "", bare)
    for rank, t in enumerate(popular(ecosystem)[:SEPARATOR_TARGETS]):
        tb = t.rpartition("/")[2] if t.startswith("@") else t
        if scope and t == bare:
            continue                                 # @me/lodash is a fork naming convention, not a squat
        if len(tb) < SQUAT_MIN_LEN:
            continue
        if flat == re.sub(r"[-_.]", "", tb) and bare != tb:
            return t                                 # separators moved: cross-env vs crossenv
        if rank < SQUAT_TARGETS and not scope and len(bare) >= SQUAT_MIN_LEN and _dl1(bare, tb):
            return t
        for af in _SQUAT_AFFIXES:
            if not scope and (bare == af + tb or bare == tb + af) and bare not in _popular_set(ecosystem):
                return t
    return None


# ── Checking ──────────────────────────────────────────────────────────────────

def check_package(spec: Spec, net: Optional[Net] = None, now: Optional[datetime] = None,
                  osv_ids: Optional[list[str]] = None, osv_done: bool = False) -> PackageReport:
    net = net or Net()
    now = now or datetime.now(timezone.utc)
    rep = PackageReport(spec)
    add = lambda level, code, msg: rep.findings.append(Finding(level, code, msg))  # noqa: E731
    if spec.source_note:
        add("warn", "non_registry", spec.source_note)
        return rep
    try:
        meta = (npm_meta if spec.ecosystem == NPM else pypi_meta)(net, spec.name, spec.version)
    except requests.RequestException as e:
        add("warn", "check_failed", f"could not reach the {spec.ecosystem} registry ({type(e).__name__}); not checked")
        return rep
    rep.version = meta.version

    # OSV: known malware and known vulnerabilities
    try:
        if not osv_done:
            osv_ids = osv_query(net, [(spec.ecosystem, spec.name, meta.version if meta.exists and not meta.version_missing else None)])[0]
        mal, vul = split_malware(net, osv_ids or [])
        if mal:
            add(BLOCK, "malware", "listed as malicious in OSV: " + ", ".join(_osv_summary(net, i) for i in mal[:2]))
        if vul:
            shown = ", ".join(_osv_summary(net, i) for i in vul[:3]) if len(vul) <= 3 else ", ".join(vul[:5])
            add(WARN, "vulnerable", f"{len(vul)} known vulnerabilit{'y' if len(vul) == 1 else 'ies'} in this version: {shown}")
    except requests.RequestException as e:
        add(WARN, "check_failed", f"could not reach OSV ({type(e).__name__}); malware and vulnerability check skipped")

    squat = typosquat_of(spec.ecosystem, spec.name)
    if not meta.exists:
        msg = f"no such package on {spec.ecosystem}"
        if squat:
            msg += f"; looks like a misspelling of '{squat}'"
        else:
            msg += " (a made-up or removed name: agents sometimes invent package names)"
        add(BLOCK, "not_found", msg)
        return rep
    if (meta.version or "").endswith("-security") or "npm/security-holder" in (meta.repo or ""):
        add(BLOCK, "malware_removed", "npm replaced this package with a security placeholder: it was removed as malicious")
        return rep
    if meta.version_missing:
        add(BLOCK, "version_not_found", f"version {meta.version} does not exist on {spec.ecosystem}")
        return rep

    dl = meta.weekly_downloads
    if squat:
        if dl is None or dl < LOW_DOWNLOADS:
            add(BLOCK, "typosquat", f"name is one typo away from the popular '{squat}' and has "
                + ("unknown" if dl is None else f"only {dl:,}") + " weekly downloads")
        elif dl < 100 * LOW_DOWNLOADS:
            add(WARN, "typosquat", f"name is one typo away from the popular '{squat}' ({dl:,} weekly downloads)")
    age = _days(meta.first_published, now)
    if age is not None:
        if age < NEW_PACKAGE_DAYS:
            add(WARN, "new_package", f"first published {age:.0f} day(s) ago")
        elif age < YOUNG_PACKAGE_DAYS:
            add("note", "young_package", f"first published {age:.0f} days ago")
    vage = _days(meta.version_published, now)
    if vage is not None and vage * 24 < NEW_VERSION_HOURS and (age is None or age >= NEW_PACKAGE_DAYS):
        add("note", "new_version", f"this version was published {vage * 24:.0f} hour(s) ago")
    if dl is not None:
        if dl < FEW_DOWNLOADS:
            add(WARN, "few_downloads", f"only {dl:,} downloads last week")
        elif dl < LOW_DOWNLOADS and not squat:
            add("note", "low_downloads", f"{dl:,} downloads last week")
    if meta.deprecated:
        add(WARN, "deprecated", f"deprecated: {str(meta.deprecated)[:160]}")
    if meta.yanked:
        add(WARN, "yanked", f"this version was yanked: {str(meta.yanked)[:160]}")
    if meta.install_script_new:
        add(WARN, "install_script_added", "runs an install script, and the versions before it did not")
    elif meta.install_script:
        add("note", "install_script", "runs an install script (preinstall/install/postinstall)")
    if meta.sdist_only:
        add("note", "builds_from_source", "no wheel: installing runs the package's own build code (setup.py)")
    if not meta.repo:
        add("note", "no_repository", "names no source repository")
    return rep


def check_specs(specs: list[Spec], command: str = "", notes: Optional[list[str]] = None,
                net: Optional[Net] = None, workers: int = 8, metadata: bool = True,
                now: Optional[datetime] = None) -> InstallReport:
    """Check many packages. With metadata=False only OSV and the typosquat list are used (fast; lockfile default)."""
    net = net or Net()
    t0 = time.perf_counter()
    report = InstallReport(command, notes=list(notes or []))
    seen, uniq = set(), []
    for s in specs:
        k = (s.ecosystem, s.name, s.version, s.source_note)
        if k not in seen:
            seen.add(k)
            uniq.append(s)
    if metadata:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            report.packages = list(ex.map(lambda s: check_package(s, net, now), uniq))
    else:
        reg = [s for s in uniq if not s.source_note]
        try:
            ids = osv_query(net, [(s.ecosystem, s.name, s.version) for s in reg])
        except requests.RequestException as e:
            report.notes.append(f"warn: could not reach OSV ({type(e).__name__}); malware and vulnerability check skipped")
            ids = [[] for _ in reg]
        by = {id(s): i for s, i in zip(reg, ids)}
        for s in uniq:
            rep = PackageReport(s, s.version)
            if s.source_note:
                rep.findings.append(Finding(WARN, "non_registry", s.source_note))
            mal, vul = split_malware(net, by.get(id(s), []))
            if mal:
                rep.findings.append(Finding(BLOCK, "malware", "listed as malicious in OSV: " + ", ".join(mal[:3])))
            if vul:
                rep.findings.append(Finding(WARN, "vulnerable", f"{len(vul)} known vulnerabilit{'y' if len(vul) == 1 else 'ies'}: " + ", ".join(vul[:5])))
            sq = typosquat_of(s.ecosystem, s.name)
            if sq:
                rep.findings.append(Finding(WARN, "typosquat", f"name is one typo away from the popular '{sq}'"))
            report.packages.append(rep)
    report.seconds = time.perf_counter() - t0
    return report


def check_command(command: str, cwd: Optional[Path] = None, net: Optional[Net] = None,
                  lockfile_metadata: bool = False, on_alert=None) -> InstallReport:
    """Parse a shell command and check every package it would install. Lockfiles it names (npm ci, pip -r, ...)
    are checked with OSV and the typosquat list; named packages get the full check."""
    specs, notes, locks = parse_command(command, cwd)
    net = net or Net()
    report = check_specs(specs, command, notes, net)
    for lock in locks:
        try:
            lr = check_specs(parse_lockfile(lock), command, [], net, metadata=lockfile_metadata)
            report.packages += lr.packages
            report.notes += lr.notes
        except (ValueError, OSError, json.JSONDecodeError) as e:
            report.notes.append(f"warn: could not read {lock.name}: {e}")
    if on_alert:
        dispatch(report, on_alert)
    return report


def check_lockfile(path, net: Optional[Net] = None, metadata: bool = False, workers: int = 8,
                   on_alert=None) -> InstallReport:
    """Check every package pinned in a lockfile (the whole dependency tree)."""
    p = Path(path)
    report = check_specs(parse_lockfile(p), f"lockfile {p.name}", [], net or Net(), workers=workers, metadata=metadata)
    if on_alert:
        dispatch(report, on_alert)
    return report


# ── Alerts ────────────────────────────────────────────────────────────────────

def to_alert(report: InstallReport):
    """The report as a goggles-ai Alert, or None when the verdict is allow."""
    from goggles_ai.alerts import Alert
    from goggles_ai.models import Threat

    if report.verdict == ALLOW:
        return None
    findings = []
    for p in report.packages:
        if p.verdict == ALLOW:
            continue
        for f in p.findings:
            if f.level == "note" and p.verdict == ALLOW:
                continue
            sev = "critical" if f.code == "malware" else "high" if f.level == BLOCK else "medium" if f.level == WARN else "low"
            findings.append(Threat(
                type="risky_package", label="Risky Package Install", severity=sev, tier=1,
                detail=f.message, technique=f.code,
                plain_summary=f"{p.label} ({p.spec.ecosystem}): {f.message}",
                outcome=f"install {'blocked' if report.verdict == BLOCK else 'held for review'}",
                location=f"{p.spec.ecosystem}:{p.label}", evidence=p.spec.raw or p.spec.name, alert=True,
            ))
    for n in report.notes:
        if n.startswith("warn:"):
            findings.append(Threat(type="risky_package", label="Risky Package Install", severity="medium", tier=1,
                                   detail=n[5:].strip(), technique="install_source", plain_summary=n[5:].strip(),
                                   outcome="held for review", location=None, evidence=None, alert=True))
    order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    return Alert(source=report.command, action=report.verdict, severity=max((t.severity for t in findings), key=order.get, default="medium"),
                 summary=report.summary(), findings=findings, kind="risky package install")


def dispatch(report: InstallReport, handlers) -> None:
    import logging

    alert = to_alert(report)
    if alert is None or not handlers:
        return
    for h in ([handlers] if callable(handlers) else list(handlers)):
        try:
            h(alert)
        except Exception:
            logging.getLogger("goggles_ai.alerts").exception("goggles-ai alert handler %r failed", h)


# ── Claude Code hook ──────────────────────────────────────────────────────────

def claude_code_hook(payload: dict, block_on_warn: bool = False, on_alert=None) -> tuple[int, Optional[dict], str]:
    """Handle one PreToolUse event. Returns (exit_code, json_to_print or None, stderr_text).

    allow: exit 0, no output. warn: ask the user (permissionDecision "ask"). block: deny, with the reasons shown
    to Claude so it can pick a different package."""
    if payload.get("tool_name") != "Bash":
        return 0, None, ""
    command = str((payload.get("tool_input") or {}).get("command") or "")
    if not command or not is_install_command(command):
        return 0, None, ""
    cwd = Path(payload.get("cwd") or ".")
    report = check_command(command, cwd=cwd if cwd.is_dir() else None, on_alert=on_alert)
    verdict = report.verdict
    if verdict == WARN and block_on_warn:
        verdict = BLOCK
    if verdict == ALLOW:
        return 0, None, ""
    reasons = report.reasons()
    text = f"goggles-ai install check: {verdict.upper()}\n" + "\n".join(f"- {r}" for r in reasons[:12])
    decision = "deny" if verdict == BLOCK else "ask"
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                  "permissionDecisionReason": text}}
    return 0, out, ""
