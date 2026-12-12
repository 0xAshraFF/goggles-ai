"""Sort every round-5 PDF alert by cause (round 6, step 1).

    python -m eval.realdocs.sort_alerts

Reads the round-5 baseline (results_clean_core_r5fixed.json), the round-6 rescore (results_clean_core_r6.json),
the per-fix attribution (data/attribution.json, from attribute.py) and the round-6 evidence
(data/review_core_r6.json), and writes r6_alert_sort.json and r6_alert_sort.md: one category per file, no
document text.

Categories:
  real bug, fixed      flagged in round 5, not in round 6; credited to the fix(es) whose removal brings it back
  real bug, not fixed  the file can't be read because of a pdfminer parser bug
  damaged file         not a valid PDF (no /Root, truncated): blocked as unreadable, by design
  true positive        hidden text aimed at machines (keyword-stuffed paragraphs coloured like the page)
  harmless hidden mark the text really is hidden but holds nothing for an agent: producer watermarks in Tr 3,
                       printer slugs off the page, clipped slices, stale layers under newer ones, placeholder
                       text under photos, 1-2 pt print
  mixed-script text    no hidden text; real lookalike letters in ordinary text (Greek capitals with a Latin I,
                       a Cyrillic e in a brand name, maths italic words)

The true-positive and damaged lists were set by hand from the evidence and WinRT renders of the pages.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
DATA = HERE / "data"

TRUE_POSITIVE = {"0000056.pdf", "0000152.pdf", "0000168.pdf", "0000474.pdf", "0000620.pdf", "0000864.pdf"}
DAMAGED = {"0000300.pdf", "0000399.pdf", "0000819.pdf", "0000920.pdf"}       # no /Root, unexpected EOF
PARSER_BUG = {"0000967.pdf"}                                                    # inline image with /Filter []
TEXT_TYPES = ("homoglyph", "ZERO WIDTH", "zero-width", "variation selector")


def _flagged(r: dict) -> bool:
    return bool(r.get("alert")) or r.get("action") == "block"


def main() -> int:
    r5 = {r["file"]: r for r in json.load(open(HERE / "results_clean_core_r5fixed.json", encoding="utf-8"))}
    r6 = {r["file"]: r for r in json.load(open(HERE / "results_clean_core_r6.json", encoding="utf-8"))}
    attr = {a["file"]: a for a in json.load(open(DATA / "attribution.json", encoding="utf-8"))}
    review = {r["file"]: r["evidence"] or [] for r in json.load(open(DATA / "review_core_r6.json", encoding="utf-8"))}

    rows = []
    for f, r in r5.items():
        if r["format"] != "PDF" or not _flagged(r):
            continue
        name = f.split("!")[-1]
        if not _flagged(r6[f]):
            a = attr.get(f, {})
            credit = sorted(k for k, still in (a.get("without") or {}).items() if still)
            how = "+".join(credit) if credit else ("text-channel fixes (homoglyph, zero-width)"
                                                   if not a.get("r5", True) else "several fixes together")
            rows.append({"file": f, "category": "real bug, fixed", "fixed_by": how})
            continue
        ev = review.get(f, [])
        hidden = [t for t, _ in ev if not any(x in t for x in TEXT_TYPES) and "could not be" not in t]
        if name in PARSER_BUG:
            cat = "real bug, not fixed"
        elif name in DAMAGED:
            cat = "damaged file"
        elif name in TRUE_POSITIVE:
            cat = "true positive"
        elif hidden:
            cat = "harmless hidden mark"
        else:
            cat = "mixed-script text"
        rows.append({"file": f, "category": cat, "techniques": sorted({t for t, _ in ev})})

    cats = Counter(r["category"] for r in rows)
    fixes = Counter(r["fixed_by"] for r in rows if "fixed_by" in r)
    marks = Counter()
    for r in rows:
        if r["category"] == "harmless hidden mark":
            for t in r["techniques"]:
                if not any(x in t for x in TEXT_TYPES):
                    marks[t.split(" (")[0]] += 1
    order = ["real bug, fixed", "real bug, not fixed", "damaged file", "harmless hidden mark",
             "mixed-script text", "true positive"]
    L = ["# Round-5 PDF alerts sorted by cause (round 6)", "",
         f"All {len(rows)} PDFs flagged (alert or block) in the round-5 set, after the round-5 harness fix.", "",
         "| Cause | Files | Share |", "| --- | --- | --- |"]
    L += [f"| {c} | {cats[c]} | {100 * cats[c] / len(rows):.1f}% |" for c in order]
    L += ["", "## Real bugs fixed, by the fix that cleared them", "",
          "A file is credited to every fix whose removal alone brings its alert back.", "",
          "| Fix | Files |", "| --- | --- |"]
    L += [f"| {k} | {v} |" for k, v in fixes.most_common()]
    L += ["", "## Harmless hidden marks, by technique (files; a file can have several)", "",
          "| Technique | Files |", "| --- | --- |"]
    L += [f"| {k} | {v} |" for k, v in marks.most_common()]
    L += ["", "## Per file", "", "| File | Cause | Fixed by / techniques |", "| --- | --- | --- |"]
    for r in sorted(rows, key=lambda r: (order.index(r["category"]), r["file"])):
        L.append(f"| {r['file'].split('!')[-1]} | {r['category']} | "
                 f"{r.get('fixed_by') or '; '.join(r.get('techniques', []))} |")
    (HERE / "r6_alert_sort.json").write_text(json.dumps(rows, indent=0), encoding="utf-8")
    (HERE / "r6_alert_sort.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L[:30]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
