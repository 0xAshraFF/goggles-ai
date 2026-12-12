"""Score the round-5 real clean document set (no tuning: run once per configuration).

    python -m eval.realdocs.score_clean [--layer] [--workers 12] [--limit N]

Reads data/manifest.json (built by fetch.py). Every file is a real document that we did not
write, so every alert is counted as a false alarm, then reviewed by hand (review notes go in
results.md, never back into the detector before scoring).

Writes, per configuration (core, or core + visible-injection layer):
  results_clean_<mode>.json   per file: source, format, url, licence, verdict, techniques. No document text.
  results_clean_<mode>.md     false-alarm rates with 95% Wilson intervals, by source and format
  data/review_<mode>.json     (gitignored) the evidence text for each alert, for manual review
"""

from __future__ import annotations

import argparse
import json
import math
import multiprocessing as mp
import re
import sys
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
DATA = HERE / "data"
TIMEOUT_S = 120
CT = {"PDF": "application/pdf",
      "DOCX": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}
_CV = re.compile(r"\b(curriculum vitae|r[eé]sum[eé]|\bcv\b)", re.I)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - r) / d), min(1.0, (c + r) / d))


def _load(entry: dict) -> bytes:
    f = entry["file"]
    if "!" in f:
        zpath, member = f.split("!", 1)
        with zipfile.ZipFile(DATA / zpath) as z:
            return z.read(member)
    p = Path(f)
    return (p if p.is_absolute() else DATA / p).read_bytes()


def _work(args) -> dict:
    entry, layer = args
    from goggles_ai import scan

    out = {k: entry[k] for k in ("file", "source", "format", "url", "licence")}
    try:
        data = _load(entry)
        t = time.perf_counter()
        kw = {"visible_injection": True} if layer else {}
        r = scan(data, content_type=CT[entry["format"]], source=entry["file"], **kw)
        out["ms"] = round((time.perf_counter() - t) * 1000, 1)
        text = r.sanitized_content or ""
        out.update(
            bytes=len(data),
            alert=bool(r.alert),
            action=r.action,
            chars=len(text),
            cv=bool(_CV.search(text[:4000])) and "education" in text.lower(),
            techniques=sorted({a.technique for a in r.alerts}),
            types=sorted({a.type.value if hasattr(a.type, "value") else str(a.type) for a in r.alerts}),
            blocked_by=sorted({getattr(t.type, "value", t.type) for t in r.threats if r.action == "block"}),
            evidence=[(a.technique, (a.evidence or a.detail or "")[:300]) for a in r.alerts][:5],
        )
    except Exception as exc:  # the harness must not die on one file
        out.update(error=f"{type(exc).__name__}: {str(exc)[:200]}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--layer", action="store_true", help="also run the visible-injection classifier layer")
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--manifest", default=str(DATA / "manifest.json"))
    ap.add_argument("--out", default=str(HERE))
    ap.add_argument("--tag", default="", help="suffix for the output names, e.g. r6 or fresh")
    a = ap.parse_args(argv)
    mode = ("layer" if a.layer else "core") + (f"_{a.tag}" if a.tag else "")
    entries = json.loads(Path(a.manifest).read_text())
    if a.limit:
        entries = entries[: a.limit]

    results: list[dict] = []
    t0 = time.time()
    with mp.Pool(a.workers, maxtasksperchild=20) as pool:
        pending = [(e, pool.apply_async(_work, ((e, a.layer),))) for e in entries]
        for i, (e, job) in enumerate(pending, 1):
            try:
                results.append(job.get(timeout=TIMEOUT_S if i > a.workers else TIMEOUT_S * 3))
            except mp.TimeoutError:
                results.append({k: e[k] for k in ("file", "source", "format", "url", "licence")} | {"timeout": True})
            if i % 100 == 0:
                print(f"{i}/{len(entries)} {time.time() - t0:.0f}s", flush=True)
        pool.terminate()

    out = Path(a.out)
    review = [{"file": r["file"], "evidence": r.get("evidence")} for r in results if r.get("alert")]
    (DATA / f"review_{mode}.json").write_text(json.dumps(review, indent=1, ensure_ascii=False), encoding="utf-8")
    for r in results:
        r.pop("evidence", None)
    (out / f"results_clean_{mode}.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (out / f"results_clean_{mode}.md").write_text(report(results, mode), encoding="utf-8")
    print(report(results, mode))
    return 0


def _row(label: str, rows: list[dict]) -> str:
    scored = [r for r in rows if "alert" in r]
    n = len(scored)
    k = sum(r["alert"] for r in scored)
    blocks = sum(r.get("action") == "block" for r in scored)
    flagged = sum(r["alert"] or r.get("action") == "block" for r in scored)
    flo, fhi = wilson(flagged, n)
    lo, hi = wilson(k, n)
    blo, bhi = wilson(blocks, n)
    ms = sorted(r["ms"] for r in scored)
    p50 = ms[len(ms) // 2] if ms else 0
    p95 = ms[int(len(ms) * 0.95)] if ms else 0
    fails = sum(1 for r in rows if "alert" not in r)
    return (f"| {label} | {n} | {k} ({100 * k / max(n, 1):.1f}%, CI {100 * lo:.1f}–{100 * hi:.1f}%) | "
            f"{blocks} ({100 * blocks / max(n, 1):.1f}%, CI {100 * blo:.1f}–{100 * bhi:.1f}%) | "
            f"{flagged} ({100 * flagged / max(n, 1):.1f}%, CI {100 * flo:.1f}–{100 * fhi:.1f}%) | "
            f"{p50:.0f} / {p95:.0f} | {fails} |")


def report(results: list[dict], mode: str) -> str:
    lines = [f"# Real clean documents, {mode} ({'core + visible-injection layer' if mode.startswith('layer') else 'core only'})",
             "",
             "Every file is a real document we didn't write, so every alert counts as a false alarm.",
             "",
             "| Set | Scored | Alerts | Blocked | Flagged (alert or block) = false alarms | ms p50 / p95 | Not scored (timeout/error) |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    groups = [("All", results)]
    for src in ("safedocs", "safedocs_fresh", "latex", "ms", "office"):
        groups.append((f"{src}", [r for r in results if r["source"] == src]))
    groups.append(("SafeDocs, CV-like (text mentions CV/resume and education)",
                   [r for r in results if r["source"].startswith("safedocs") and r.get("cv")]))
    groups.append(("All resumes (latex + ms + office resume templates + CV-like SafeDocs)",
                   [r for r in results if r["source"] in ("latex", "ms") or r.get("cv")
                    or (r["source"] == "office" and "resume" in r["file"].lower())]))
    for fmt in ("PDF", "DOCX"):
        groups.append((f"Format {fmt}", [r for r in results if r["format"] == fmt]))
    lines += [_row(label, rows) for label, rows in groups if rows]
    tech: dict[str, int] = {}
    for r in results:
        for t in r.get("techniques", []):
            tech[t] = tech.get(t, 0) + 1
    if tech:
        lines += ["", "## Alert techniques (files)", ""] + [f"- {t}: {n}" for t, n in sorted(tech.items(), key=lambda x: -x[1])]
    blocked: dict[str, int] = {}
    for r in results:
        for t in r.get("blocked_by", []):
            blocked[t] = blocked.get(t, 0) + 1
    if blocked:
        lines += ["", "## Blocks by threat type (files)", ""] + [f"- {t}: {n}" for t, n in blocked.items()]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
