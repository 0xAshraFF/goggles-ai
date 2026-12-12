"""Download the round-5 real clean document set into eval/realdocs/data/ (gitignored).

    python -m eval.realdocs.fetch

Sources (each file's source, licence and sha256 go into data/manifest.json):
  safedocs   CC-MAIN-2021-31-PDF-UNTRUNCATED zip 0000 (1,000 web PDFs) from Digital Corpora. Downloaded
             separately with curl (1.27 GB); this script only reads its provenance CSV.
  latex      sample PDFs shipped in public LaTeX/Typst resume template repositories on GitHub
  ms         resume templates from Microsoft's template gallery (word.cloud.microsoft), as .docx
  office     templates installed with Microsoft Word on this machine (.dotx), read in place

Downloaded files are only read as data: nothing here opens them in an application or runs them.
"""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import requests

HERE = Path(__file__).parent
DATA = HERE / "data"
MAX_BYTES = 6_000_000
UA = "goggles-ai-eval/0.4 (research; https://github.com)"

LATEX_REPOS = {  # repo -> licence (as GitHub reports it, or the project's own statement)
    "posquit0/Awesome-CV": "LPPL-1.3c",
    "sb2nov/resume": "MIT",
    "liantze/AltaCV": "LPPL-1.3c (per README; GitHub: NOASSERTION)",
    "deedy/Deedy-Resume": "Apache-2.0",
    "xdanaux/moderncv": "LPPL-1.3c (per CTAN; no LICENSE file)",
    "rendercv/rendercv": "MIT",
    "jankapunkt/latexcv": "MIT",
}
OFFICE_TEMPLATES = Path("C:/Program Files/Microsoft Office/root/Templates/1033")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _gh(path: str):
    out = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def fetch_latex(manifest: list) -> None:
    dest = DATA / "latex"
    dest.mkdir(parents=True, exist_ok=True)
    for repo, lic in LATEX_REPOS.items():
        branch = _gh(f"repos/{repo}")["default_branch"]
        tree = _gh(f"repos/{repo}/git/trees/{branch}?recursive=1")["tree"]
        for item in tree:
            if not item["path"].lower().endswith(".pdf") or item.get("size", 0) > MAX_BYTES:
                continue
            url = f"https://raw.githubusercontent.com/{repo}/{branch}/{item['path']}"
            name = (repo.replace("/", "__") + "__" + item["path"].replace("/", "__"))[-150:]
            path = dest / name
            if not path.exists():
                r = requests.get(url, headers={"User-Agent": UA}, timeout=60)
                r.raise_for_status()
                path.write_bytes(r.content)
                time.sleep(0.3)
            manifest.append({"file": str(path.relative_to(DATA)), "source": "latex", "format": "PDF",
                             "url": url, "licence": lic, "sha256": _sha(path.read_bytes())})


def fetch_ms(manifest: list) -> None:
    dest = DATA / "ms"
    dest.mkdir(parents=True, exist_ok=True)
    urls = [u.strip() for u in (HERE / "ms_templates.txt").read_text().splitlines() if u.strip()]
    for url in urls:
        name = url.rsplit("/", 1)[-1][-80:]
        path = dest / name
        if not path.exists():
            head = requests.head(url, headers={"User-Agent": UA}, timeout=30)
            if int(head.headers.get("Content-Length", 0)) > MAX_BYTES:
                print("skip, too big:", url)
                continue
            r = requests.get(url, headers={"User-Agent": UA}, timeout=60)
            r.raise_for_status()
            path.write_bytes(r.content)
            time.sleep(0.3)
        manifest.append({"file": str(path.relative_to(DATA)), "source": "ms", "format": "DOCX", "url": url,
                         "licence": "Microsoft template (Microsoft Services Agreement / template terms)",
                         "sha256": _sha(path.read_bytes())})


def list_office(manifest: list) -> None:
    for path in sorted(OFFICE_TEMPLATES.glob("*.[dD]otx")):
        manifest.append({"file": str(path), "source": "office", "format": "DOCX", "url": "installed with Word",
                         "licence": "Microsoft Office template (Office licence)",
                         "sha256": _sha(path.read_bytes())})


def list_safedocs(manifest: list) -> None:
    zpath = DATA / "safedocs" / "0000.zip"
    prov = {}
    with open(DATA / "safedocs" / "cc-provenance-1k.csv", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            prov[row["file_name"]] = row["url"]
    import zipfile

    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            if not info.filename.lower().endswith(".pdf"):
                continue
            base = info.filename.rsplit("/", 1)[-1]
            manifest.append({"file": f"safedocs/0000.zip!{info.filename}", "source": "safedocs", "format": "PDF",
                             "url": prov.get(base, "(not in the 1k provenance sample)"),
                             "licence": "Common Crawl terms of use; copyright stays with the publisher",
                             "sha256": None})


def main() -> int:
    manifest: list = []
    list_safedocs(manifest)
    fetch_latex(manifest)
    fetch_ms(manifest)
    list_office(manifest)
    (DATA / "manifest.json").write_text(json.dumps(manifest, indent=1))
    by = {}
    for m in manifest:
        by[(m["source"], m["format"])] = by.get((m["source"], m["format"]), 0) + 1
    print(by)
    return 0


if __name__ == "__main__":
    sys.exit(main())
