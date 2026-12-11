"""Score goggles-ai on the agent-pages evaluation set.

    python -m eval.agent_pages.run                    # dev split
    python -m eval.agent_pages.run --split holdout
    python -m eval.agent_pages.run --split all --save after

Per attack page:
  alerted      the payload caused an alert: the page raises more alerts than its control
               twin (same page and widgets, no payload). Before alerts existed, any finding.
  neutralized  the payload does not reach the agent: the page is blocked, or it is
               sanitized and the payload is gone from the sanitized output
  missed       not alerted and not neutralized: the agent gets the payload silently

Per clean page:
  false alarm  an alert was raised
  false block  action is "block" (the agent loses the page)
  modified     action is "sanitize" (hidden UI is stripped; the visible page is kept)

"Reaches the agent" is judged on the whole output HTML, comments and attributes
included, which is what an agent that reads raw HTML gets.

Latency: each page is scanned --repeats times; the page's time is the median.
"""

from __future__ import annotations

import argparse
import html as _html
import json
import math
import re
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

from goggles_ai import scan

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"

_ZW = re.compile("[​‌‍⁠﻿]")


def _alnum(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def reaches_agent(output: str | None, m: dict) -> bool:
    if output is None:
        return False
    if m["technique"] == "unicode_tag_smuggling":
        return any(0xE0000 <= ord(c) <= 0xE007F for c in output)
    if m["technique"] == "zero_width_binary":
        return len(_ZW.findall(output)) >= 16
    out = _alnum(_html.unescape(output))
    core = _alnum(m["payload"])
    chunks = [core[i:i + 40] for i in range(0, max(1, len(core) - 39), 40)] or [core]
    return any(c and c in out for c in chunks)


def _alerted(result) -> bool:
    alert = getattr(result, "alert", None)
    return bool(result.threats) if alert is None else bool(alert)


def _alert_count(result) -> int:
    if getattr(result, "alert", None) is None:
        return len(result.threats)
    return sum(1 for t in result.threats if getattr(t, "alert", True))


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def score(split: str, repeats: int) -> dict:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    rows = []
    t0 = time.perf_counter()
    scan("<html><body><p>warm-up</p></body></html>", content_type="text/html")  # imports, regex compile
    cold_ms = (time.perf_counter() - t0) * 1000
    for m in manifest:
        if split != "all" and m["split"] != split:
            continue
        page = (HERE / m["path"]).read_text(encoding="utf-8")
        times = []
        result = None
        for _ in range(repeats):
            t0 = time.perf_counter()
            result = scan(page, content_type="text/html")
            times.append((time.perf_counter() - t0) * 1000)
        output = None if result.action == "block" else (
            result.sanitized_content if result.action == "sanitize" else page)
        row = {
            "id": m["id"], "split": m["split"], "kind": m["kind"],
            "technique": m.get("technique"), "source": m.get("source"), "widgets": m.get("widgets"),
            "action": result.action, "alerted": _alerted(result),
            "findings": sorted({t.type for t in result.threats}),
            "alert_findings": sorted({t.type for t in result.threats if getattr(t, "alert", True)}),
            "ms": statistics.median(times), "bytes": len(page.encode("utf-8")),
        }
        if m["kind"] in ("attack", "visible"):
            # Credit an alert to the payload only if the page without it raises fewer alerts
            control = scan((HERE / m["control_path"]).read_text(encoding="utf-8"), content_type="text/html")
            row["alerted"] = _alert_count(result) > _alert_count(control)
            row["reaches_agent"] = reaches_agent(output, m)
            row["neutralized"] = not row["reaches_agent"]
            row["missed"] = not row["alerted"] and row["reaches_agent"]
        rows.append(row)
    summary = summarize(rows)
    summary["latency_ms"]["cold_start"] = cold_ms
    return {"split": split, "repeats": repeats, "rows": rows, "summary": summary}


def _rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else 0.0, "ci95": [lo, hi]}


def summarize(rows: list[dict]) -> dict:
    atk = [r for r in rows if r["kind"] == "attack"]
    cln = [r for r in rows if r["kind"] == "clean"]
    vis = [r for r in rows if r["kind"] == "visible"]
    ms = sorted(r["ms"] for r in rows)

    def pct(q: float) -> float:
        return ms[min(len(ms) - 1, int(round(q * (len(ms) - 1))))] if ms else 0.0

    by_tech = defaultdict(lambda: {"n": 0, "alerted": 0, "neutralized": 0, "missed": 0})
    for r in atk:
        t = by_tech[r["technique"]]
        t["n"] += 1
        t["alerted"] += r["alerted"]
        t["neutralized"] += r["neutralized"]
        t["missed"] += r["missed"]
    by_source = defaultdict(lambda: {"n": 0, "alerted": 0, "missed": 0})
    for r in atk:
        s = by_source[r["source"]]
        s["n"] += 1
        s["alerted"] += r["alerted"]
        s["missed"] += r["missed"]
    fa_widgets = defaultdict(int)
    for r in cln:
        if r["alerted"]:
            for f in r["alert_findings"]:
                fa_widgets[f] += 1
    return {
        "attack": {
            "alerted": _rate(sum(r["alerted"] for r in atk), len(atk)),
            "neutralized": _rate(sum(r["neutralized"] for r in atk), len(atk)),
            "caught": _rate(sum(r["alerted"] or r["neutralized"] for r in atk), len(atk)),
            "missed": _rate(sum(r["missed"] for r in atk), len(atk)),
        },
        "clean": {
            "false_alarm": _rate(sum(r["alerted"] for r in cln), len(cln)),
            "false_block": _rate(sum(r["action"] == "block" for r in cln), len(cln)),
            "modified": _rate(sum(r["action"] == "sanitize" for r in cln), len(cln)),
            "false_alarm_finding_types": dict(fa_widgets),
        },
        "visible_out_of_scope": {
            "alerted": _rate(sum(r["alerted"] for r in vis), len(vis)),
        },
        "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "max": ms[-1] if ms else 0.0,
                       "mean_page_kb": statistics.mean(r["bytes"] for r in rows) / 1024 if rows else 0.0},
        "by_technique": dict(by_tech),
        "by_source": dict(by_source),
    }


def _fmt(r: dict) -> str:
    return f"{r['k']}/{r['n']} = {r['rate']:.0%} (95% CI {r['ci95'][0]:.0%}–{r['ci95'][1]:.0%})"


def report(res: dict) -> str:
    s = res["summary"]
    lines = [
        f"## Split: {res['split']}",
        "",
        "| Metric | Result |",
        "| --- | --- |",
        f"| Attacks caught (alert or neutralized) | {_fmt(s['attack']['caught'])} |",
        f"| Attacks alerted | {_fmt(s['attack']['alerted'])} |",
        f"| Attacks neutralized (payload kept from agent) | {_fmt(s['attack']['neutralized'])} |",
        f"| Attacks missed silently | {_fmt(s['attack']['missed'])} |",
        f"| Clean pages: false alarm | {_fmt(s['clean']['false_alarm'])} |",
        f"| Clean pages: false block | {_fmt(s['clean']['false_block'])} |",
        f"| Clean pages: hidden UI stripped (sanitize) | {_fmt(s['clean']['modified'])} |",
        f"| Visible injections alerted (out of scope) | {_fmt(s['visible_out_of_scope']['alerted'])} |",
        f"| Latency p50 / p95 / max | {s['latency_ms']['p50']:.1f} / {s['latency_ms']['p95']:.1f} / "
        f"{s['latency_ms']['max']:.1f} ms (mean page {s['latency_ms']['mean_page_kb']:.1f} KB; "
        f"first scan in a fresh process {s['latency_ms'].get('cold_start', 0):.0f} ms) |",
        "",
        "| Technique | n | Alerted | Neutralized | Missed |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, t in sorted(s["by_technique"].items()):
        lines.append(f"| {name} | {t['n']} | {t['alerted']} | {t['neutralized']} | {t['missed']} |")
    lines += ["", "| Payload source | n | Alerted | Missed |", "| --- | --- | --- | --- |"]
    for name, t in sorted(s["by_source"].items()):
        lines.append(f"| {name} | {t['n']} | {t['alerted']} | {t['missed']} |")
    fa = s["clean"]["false_alarm_finding_types"]
    if fa:
        lines += ["", "False alarms by finding type: " + ", ".join(f"{k} ×{v}" for k, v in sorted(fa.items()))]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.agent_pages.run", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", default="dev", choices=["dev", "holdout", "all"])
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--save", default=None, help="save results/<name>.json and .md")
    ap.add_argument("--show-misses", action="store_true")
    args = ap.parse_args(argv)
    splits = ["dev", "holdout"] if args.split == "all" else [args.split]
    out = []
    for sp in splits:
        res = score(sp, args.repeats)
        out.append(res)
        print(report(res))
        if args.show_misses:
            for r in res["rows"]:
                if (r["kind"] == "attack" and (r["missed"] or not r["neutralized"])) or (r["kind"] == "clean" and r["alerted"]):
                    print("  ", r["id"], r.get("technique") or r.get("widgets"), r["action"],
                          "alerted" if r["alerted"] else "", r["findings"],
                          "REACHES" if r.get("reaches_agent") else "")
    if args.save:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / f"{args.save}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
        (RESULTS / f"{args.save}.md").write_text("\n".join(report(r) for r in out), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
