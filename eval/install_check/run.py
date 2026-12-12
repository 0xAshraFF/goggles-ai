"""Evaluate the install check against live public APIs. Nothing is installed, downloaded or run.

    python -m eval.install_check.run            # writes eval/install_check/results.json and results.md

Sets:
  malicious   50 npm + 50 PyPI names sampled (seed 5) from ossf/malicious-packages (Apache-2.0): every one has an
              OSV MAL- entry. Read from the GitHub tree listing (names only).
  incidents   typosquats from public incident reports: the 2017 npm "hacktask" campaign, the 2017 SK-CSIRT PyPI
              list, and the 2019 jeIlyfish / python3-dateutil case. Most were removed from the registries.
  typos       one-typo misspellings of the top-50 names in each ecosystem (swap two middle letters), generated
              here. Whether each exists is whatever the registry says today.
  top         the top 200 npm and top 200 PyPI packages by downloads, latest version: every warn or block is a
              false alarm. Note they are also on the typosquat allow-list by construction.
"""

from __future__ import annotations

import json
import math
import random
import statistics
import subprocess
import time
from collections import Counter
from pathlib import Path

from goggles_ai.install_check import NPM, PYPI, Net, Spec, check_package, popular

HERE = Path(__file__).resolve().parent

INCIDENTS = {
    NPM: ["crossenv", "babelcli", "d3.js", "fabric-js", "ffmpegs", "gruntcli", "http-proxy.js", "jquery.js",
          "mariadb", "mongose", "mssql.js", "mssql-node", "mysqljs", "node-fabric", "node-opencv", "node-opensl",
          "node-openssl", "node-sqlite", "node-tkinter", "nodecaffe", "nodefabric", "nodeffmpeg", "nodemailer-js",
          "nodemailer.js", "nodemssql", "noderequest", "nodesass", "nodesqlite", "opencv.js", "openssl.js",
          "proxy.js", "shadowsock", "smb", "sqlite.js", "sqliter", "sqlserver", "tkinter"],
    PYPI: ["colourama", "jeilyfish", "python3-dateutil", "acqusition", "apidev-coop", "bzip", "crypt",
           "django-server", "pwd", "setup-tools", "telnet", "urlib3", "urllib"],
}


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if n == 0:
        return "n/a"
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return f"{k}/{n} = {100 * p:.1f}% (CI {100 * max(0, (c - r) / d):.1f}–{100 * min(1, (c + r) / d):.1f}%)"


def malicious_sample(eco_dir: str, n: int) -> list[str]:
    sha = subprocess.run(["gh", "api", "repos/ossf/malicious-packages/contents/osv/malicious",
                          "--jq", f'.[] | select(.name=="{eco_dir}") | .sha'],
                         capture_output=True, text=True, check=True).stdout.strip()
    names = json.loads(subprocess.run(["gh", "api", f"repos/ossf/malicious-packages/git/trees/{sha}",
                                       "--jq", "[.tree[] | select(.type==\"tree\") | .path]"],
                                      capture_output=True, text=True, check=True).stdout)
    names = sorted(x for x in names if not x.startswith("@"))
    return random.Random(5).sample(names, n)


def typo(name: str) -> str:
    i = len(name) // 2
    if name[i] == name[i - 1]:
        i -= 1
    return name[:i - 1] + name[i] + name[i - 1] + name[i + 1:]


def main() -> None:
    net = Net()
    items: list[tuple[str, Spec]] = []
    for eco, d in ((NPM, "npm"), (PYPI, "pypi")):
        items += [("malicious", Spec(eco, n.lower(), raw=n)) for n in malicious_sample(d, 50)]
        items += [("incidents", Spec(eco, n, raw=n)) for n in INCIDENTS[eco]]
        tops = [n for n in popular(eco) if not n.startswith("@")][:50]
        items += [("typos", Spec(eco, typo(n), raw=n)) for n in tops if typo(n) != n and len(n) >= 5]
        items += [("top", Spec(eco, n, raw=n)) for n in popular(eco)[:200]]
    rows = []
    from concurrent.futures import ThreadPoolExecutor

    def run(item):
        group, spec = item
        t = time.perf_counter()
        rep = check_package(spec, net)
        return {"group": group, "ecosystem": spec.ecosystem, "name": spec.name, "version": rep.version,
                "verdict": rep.verdict, "codes": [f.code for f in rep.findings],
                "reasons": [f"{f.level}: {f.message}" for f in rep.findings], "seconds": round(time.perf_counter() - t, 2)}

    with ThreadPoolExecutor(max_workers=4) as ex:
        rows = list(ex.map(run, items))
    (HERE / "results.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")

    md = ["# Install check, live evaluation", "", f"Run {time.strftime('%Y-%m-%d')}. Public APIs only; nothing installed.", "",
          "| Set | Ecosystem | Blocked | Warned or blocked | Allowed | s p50 / p95 |", "| --- | --- | --- | --- | --- | --- |"]
    for g in ["malicious", "incidents", "typos", "top"]:
        for eco in [NPM, PYPI, None]:
            rs = [r for r in rows if r["group"] == g and (eco is None or r["ecosystem"] == eco)]
            if not rs:
                continue
            b = sum(r["verdict"] == "block" for r in rs)
            wb = sum(r["verdict"] != "allow" for r in rs)
            s = sorted(r["seconds"] for r in rs)
            md.append(f"| {g} | {eco or 'both'} | {wilson(b, len(rs))} | {wilson(wb, len(rs))} | {len(rs) - wb} | "
                      f"{statistics.median(s):.1f} / {s[int(0.95 * (len(s) - 1))]:.1f} |")
    md += ["", "For `top`, every warn or block is a false alarm.", "", "## Which signal decided (non-allow verdicts)", ""]
    for g in ["malicious", "incidents", "typos", "top"]:
        c = Counter(code for r in rows if r["group"] == g and r["verdict"] != "allow" for code in r["codes"])
        md.append(f"- **{g}**: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    md += ["", "## Top-200 packages that did not get allow (false alarms)", ""]
    for r in rows:
        if r["group"] == "top" and r["verdict"] != "allow":
            md.append(f"- {r['ecosystem']} {r['name']}@{r['version']}: {r['verdict']}: " + "; ".join(r["reasons"]))
    md += ["", "## Known-bad that got allow (misses)", ""]
    for r in rows:
        if r["group"] in {"malicious", "incidents"} and r["verdict"] == "allow":
            md.append(f"- {r['group']} {r['ecosystem']} {r['name']}@{r['version']}: " + "; ".join(r["reasons"]))
    (HERE / "results.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
