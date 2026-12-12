"""Which round-6 fix removed which round-5 false alarm (leave-one-out over pdf_hidden_text.FIXES).

    python -m eval.realdocs.attribute [--results results_clean_core_r5fixed.json] [--workers 12]

For every PDF that round 5 flagged (alert or block), scans it with:
  all fixes off   (must reproduce round 5: a check that the switches really restore the old reading)
  all fixes on
  all on but one  (for each fix)
An alert that goes away with all fixes on is credited to the fix whose removal brings it back, or to
"several fixes together" when no single one does.

Writes data/attribution.json (gitignored: includes the hidden text, for the hand review that sorts what
is still flagged into harmless marks, true positives and remaining bugs).
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
from pathlib import Path

from eval.realdocs.score_clean import CT, DATA, HERE, _load

FIX_NAMES = ["page_box", "colour_spaces", "hue", "geometry", "stroke_text", "blend", "overprint"]


def _scan(entry, config: dict):
    from goggles_ai import scan
    from goggles_ai.detectors import pdf_hidden_text as P

    saved = dict(P.FIXES)
    P.FIXES.update(config)
    try:
        r = scan(_load(entry), content_type=CT[entry["format"]], source=entry["file"])
    finally:
        P.FIXES.update(saved)
    flagged = bool(r.alert or r.action == "block")
    found = [(getattr(t.type, "value", t.type), t.technique, (t.evidence or t.detail or "")[:400])
             for t in r.threats if t.alert or r.action == "block"]
    return flagged, found


def _work(entry) -> dict:
    out = {"file": entry["file"], "url": entry.get("url")}
    try:
        off = {k: False for k in FIX_NAMES}
        on = {k: True for k in FIX_NAMES}
        out["r5"], out["r5_found"] = _scan(entry, off)
        out["r6"], out["r6_found"] = _scan(entry, on)
        out["without"] = {}
        if out["r5"] and not out["r6"]:
            for k in FIX_NAMES:
                out["without"][k] = _scan(entry, {**on, k: False})[0]
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"[:300]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(HERE / "results_clean_core_r5fixed.json"))
    ap.add_argument("--workers", type=int, default=12)
    a = ap.parse_args(argv)
    res = json.loads(Path(a.results).read_text(encoding="utf-8"))
    manifest = {e["file"]: e for e in json.loads((DATA / "manifest.json").read_text())}
    todo = [manifest[r["file"]] for r in res
            if r["format"] == "PDF" and (r.get("alert") or r.get("action") == "block")]
    with mp.Pool(a.workers, maxtasksperchild=10) as pool:
        rows = pool.map(_work, todo, chunksize=1)
    for r in rows:
        if r.get("r5") and not r.get("r6"):
            back = [k for k, v in r["without"].items() if v]
            r["credit"] = back[0] if len(back) == 1 else ("several fixes together" if not back else "+".join(back))
    (DATA / "attribution.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    n = len(rows)
    print(f"{n} round-5 flagged PDFs; reproduced with fixes off: {sum(bool(r.get('r5')) for r in rows)}; "
          f"still flagged with fixes on: {sum(bool(r.get('r6')) for r in rows)}; errors: {sum('error' in r for r in rows)}")
    from collections import Counter

    print(Counter(r.get("credit") for r in rows if "credit" in r).most_common())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
