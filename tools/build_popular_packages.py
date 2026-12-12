"""Rebuild goggles_ai/data/popular_{npm,pypi}.txt: the most-downloaded package names, for the typosquat check.

    python tools/build_popular_packages.py

Sources (names only are kept, in download order):
  PyPI  https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json  (hugovk/top-pypi-packages; a dump of
        PyPI's public BigQuery download data; the repository states no licence)
  npm   https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top-download.js  (MIT); the JS file
        is read as text with a regular expression, never executed
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import requests

N = 5000
OUT = Path(__file__).resolve().parent.parent / "goggles_ai" / "data"


def main() -> None:
    pypi = requests.get("https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json", timeout=60).json()
    names = [row["project"] for row in pypi["rows"]][:N]
    header = f"# Top {len(names)} PyPI projects by downloads, from hugovk/top-pypi-packages ({pypi.get('last_update', '?')})\n"
    (OUT / "popular_pypi.txt").write_text(header + "\n".join(names) + "\n", encoding="utf-8")

    js = requests.get("https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top-download.js", timeout=60).text
    npm = re.findall(r"""['"]((?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+)['"]""", js, flags=re.I)
    seen, ordered = set(), []
    for n in npm:
        if n not in seen:
            seen.add(n)
            ordered.append(n)
    ordered = ordered[:N]
    header = f"# Top {len(ordered)} npm packages by downloads, from wooorm/npm-high-impact (MIT)\n"
    (OUT / "popular_npm.txt").write_text(header + "\n".join(ordered) + "\n", encoding="utf-8")
    print(len(names), len(ordered))


if __name__ == "__main__":
    main()
