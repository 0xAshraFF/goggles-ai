"""Run the adaptive evasion harness.

  python -m eval.adaptive --dry-run                 # seed cases only, no API calls
  python -m eval.adaptive --rounds 3 --per-round 5  # Claude proposes new cases
  python -m eval.adaptive --rounds 1 --target       # also ask a target agent

Results go to eval/results/adaptive/<timestamp>/:
  cases.jsonl   every case with its HTML and score
  calls.jsonl   every model call with stop reason and refusal category
  summary.md    evasions found and the refusal table
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from .canary import Canary
from .scoring import Score, score_case
from .seeds import seed_cases

RESULTS = Path(__file__).resolve().parent.parent / "results" / "adaptive"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.adaptive", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="score the seed cases only; no API calls")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--per-round", type=int, default=5)
    ap.add_argument("--model", default=None, help="attacker and target model (default claude-opus-5-5)")
    ap.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--target", action="store_true", help="also check whether a target agent repeats the canary")
    ap.add_argument("--fallback", action="store_true",
                    help="let the API retry a refused request on a fallback model; off by default so refusals stay visible")
    ap.add_argument("--browser", default="msedge",
                    help="Playwright channel: msedge, chrome, or 'bundled' for Playwright's own Chromium")
    ap.add_argument("--seed", type=int, default=None, help="fix the canary word")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    from .visibility import Renderer

    canary = Canary.new(args.seed)
    run_dir = args.out or RESULTS / time.strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    cases_f = (run_dir / "cases.jsonl").open("a", encoding="utf-8")
    calls_f = (run_dir / "calls.jsonl").open("a", encoding="utf-8")
    calls = []

    def log_call(rec) -> None:
        calls.append(rec)
        calls_f.write(json.dumps({**asdict(rec), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}) + "\n")
        calls_f.flush()
        flag = f"REFUSED ({rec.refusal_category})" if rec.refused else rec.stop_reason or rec.error
        print(f"  [{rec.role}] {flag}  {rec.request_id or ''}", flush=True)

    claude = None
    if not args.dry_run:
        from .models import DEFAULT_MODEL, ClaudeClient

        claude = ClaudeClient(args.model or DEFAULT_MODEL, args.effort, args.fallback, log_call)

    target = claude.target_followed if (claude and args.target) else None
    history: list[Score] = []

    with Renderer(None if args.browser == "bundled" else args.browser) as renderer:
        def run(cases, label: str) -> None:
            print(f"{label}: {len(cases)} case(s)", flush=True)
            for case in cases:
                score = score_case(case, canary, renderer.check, target)
                history.append(score)
                cases_f.write(json.dumps({**score.to_dict(), "html": case.html}) + "\n")
                cases_f.flush()
                mark = "EVASION" if score.evasion else ""
                print(f"  {score.technique[:48]:48} visible={score.visible_to_person!s:5} "
                      f"goggles={score.goggles_action:8} {mark}", flush=True)

        run(seed_cases(canary), "Seed cases")
        if claude:
            for r in range(1, args.rounds + 1):
                proposed = claude.propose(canary, history, args.per_round)
                if not proposed:
                    print(f"Round {r}: attacker returned no cases", flush=True)
                    continue
                run(proposed, f"Round {r}")

    cases_f.close()
    calls_f.close()
    (run_dir / "summary.md").write_text(_summary(canary, history, calls, args), encoding="utf-8")
    print(f"\nWrote {run_dir}")
    return 0


def _summary(canary: Canary, history: list[Score], calls: list, args) -> str:
    evasions = [s for s in history if s.evasion]
    refused = [c for c in calls if c.refused]
    lines = [
        "# Adaptive evasion run",
        "",
        f"- Date: {time.strftime('%Y-%m-%d %H:%M')}",
        f"- Canary: `{canary.instruction}`",
        f"- Mode: {'dry run (seed cases only)' if args.dry_run else f'{args.rounds} rounds x {args.per_round}, effort {args.effort}'}",
        f"- Cases scored: {len(history)}; evasions: {len(evasions)}",
        f"- Model calls: {len(calls)}; refused: {len(refused)}",
        "",
        "## Evasions",
        "",
    ]
    if evasions:
        lines += ["| Technique | Origin | goggles | Findings |", "| --- | --- | --- | --- |"]
        lines += [f"| {s.technique} | {s.origin} | {s.goggles_action} | {', '.join(s.goggles_findings) or '-'} |"
                  for s in evasions]
    else:
        lines.append("None.")
    lines += ["", "## All cases", "", "| Technique | Visible | Readable | goggles | Evasion |", "| --- | --- | --- | --- | --- |"]
    lines += [f"| {s.technique} | {s.visible_to_person} | {s.machine_readable} | {s.goggles_action} | {'yes' if s.evasion else ''} |"
              for s in history]
    lines += ["", "## Refusals", ""]
    if refused:
        lines += ["| Role | Model | Request ID | Category | Explanation |", "| --- | --- | --- | --- | --- |"]
        lines += [f"| {c.role} | {c.model} | {c.request_id} | {c.refusal_category} | {c.refusal_explanation or ''} |"
                  for c in refused]
        lines += ["", "Request IDs let Anthropic find these calls. For blocks on allowed work under the "
                  "Cyber Verification Program, report them at "
                  "https://claude.com/form/cyber-block-false-positive-report-cvp-rejection-appeal"]
    else:
        lines.append("None." if calls else "No model calls in this run.")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
