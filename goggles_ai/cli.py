"""goggles-ai command line.

    goggles-ai scan https://example.com          # URL, file path, or - for stdin
    goggles-ai scan page.html --json             # full result as JSON
    goggles-ai scan page.html --text             # print the safe text an agent would get
    goggles-ai scan ./inbox/ --slack URL         # every file in a folder, alerts to Slack
    goggles-ai scan ./resumes/                   # PDF and Word resumes: hidden text, tiny fonts, off-page
    goggles-ai demo                              # scan the bundled sample attack pack
    goggles-ai hijack-demo                       # 25-second before/after with a toy agent
    goggles-ai samples ./attack-pack             # copy the sample pack out
    goggles-ai mcp                               # run the MCP server (stdio)

Exit codes for `scan`: 0 nothing to report, 1 alert, 2 blocked, 3 error.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Optional

from goggles_ai import ScanPolicy, alerts, scan, scan_file, scan_url
from goggles_ai.guard import to_text
from goggles_ai.models import ScanResult

SAMPLES = Path(__file__).resolve().parent / "samples"
_TEXT_SUFFIXES = {".html", ".htm", ".xhtml", ".txt", ".md", ".eml", ".png", ".jpg", ".jpeg", ".gif", ".webp",
                  ".pdf", ".docx"}


def _out(s: str = "") -> None:
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    sys.stdout.write(s.encode(enc, errors="replace").decode(enc, errors="replace") + "\n")


def _verdict(r: ScanResult) -> str:
    if r.action == "block":
        return "BLOCKED"
    if r.alert:
        return "ALERT"
    if r.threats:
        return "cleaned"
    return "clean"


def _report(name: str, r: ScanResult, verbose: bool) -> None:
    v = _verdict(r)
    detail = {
        "BLOCKED": f"blocked ({r.max_alert_severity or r.max_severity})",
        "ALERT": f"hidden attack removed ({r.max_alert_severity})",
        "cleaned": "harmless hidden content stripped, no attack found",
        "clean": "nothing hidden",
    }[v]
    _out(f"{v:8} {name}  - {detail}  [{r.scan_time_ms} ms]")
    shown = r.alerts if not verbose else r.threats
    for t in shown:
        _out(f"         {t.label} at {t.location or '?'} ({t.technique})")
        if t.evidence:
            ev = " ".join(t.evidence.split())
            _out(f"           \"{ev[:140]}{'...' if len(ev) > 140 else ''}\"")


def _handlers(args) -> list:
    hs = []
    if args.webhook:
        hs.append(alerts.webhook(args.webhook, background=False))
    if args.slack:
        hs.append(alerts.slack(args.slack, background=False))
    if args.log:
        hs.append(alerts.jsonl(args.log))
    return hs


def _policy(args) -> Optional[ScanPolicy]:
    if args.strict:
        return ScanPolicy(on_structural_hiding="block")
    return None


def _scan_target(target: str, args) -> ScanResult:
    hs, policy = _handlers(args), _policy(args)
    vi = getattr(args, "visible_injection", False)
    if target.startswith(("http://", "https://")):
        return scan_url(target, policy=policy, on_alert=hs, render=args.render, visible_injection=vi)
    if target == "-":
        data = sys.stdin.read()
        return scan(data, content_type=args.content_type, policy=policy, on_alert=hs, source="stdin",
                    visible_injection=vi)
    return scan_file(target, policy=policy, on_alert=hs, visible_injection=vi)


def cmd_fetch_model(args) -> int:
    from goggles_ai.detectors import visible_injection as vi

    dest = Path(args.dir) if args.dir else vi.default_model_dir()
    _out(f"{vi.MODEL_ID} ({vi.LICENCE}), revision {vi.REVISION[:12]}, into {dest}")
    vi.download_model(dest, progress=_out)
    problems = vi.verify(dest)
    if problems:
        _out("verification failed: " + "; ".join(problems))
        return 1
    _out("model files verified. Use: goggles-ai scan --visible-injection ...  or  Guard(visible_injection=True)")
    return 0


def cmd_scan(args) -> int:
    targets: list[str] = []
    for t in args.targets:
        p = Path(t)
        if p.is_dir():
            targets += [str(f) for f in sorted(p.rglob("*")) if f.is_file() and f.suffix.lower() in _TEXT_SUFFIXES]
        else:
            targets.append(t)
    worst = 0
    results = []
    for t in targets:
        try:
            r = _scan_target(t, args)
        except Exception as exc:
            _out(f"ERROR    {t}  - {exc}")
            worst = max(worst, 3)
            continue
        results.append((t, r))
        worst = max(worst, 2 if r.action == "block" else 1 if r.alert else 0)
        if args.json:
            continue
        if args.text:
            if r.action == "block":
                _out(f"[blocked: {', '.join(sorted({x.label for x in r.threats}))}]")
            else:
                content = r.sanitized_content or ""
                is_doc = Path(t).suffix.lower() in (".pdf", ".docx")
                _out(to_text(content) if "<" in content and not is_doc else content)
            continue
        _report(t, r, args.verbose)
    if args.json:
        payload = [{"target": t, **r.model_dump()} for t, r in results]
        _out(json.dumps(payload[0] if len(payload) == 1 else payload, indent=2, ensure_ascii=False))
    return worst


def cmd_demo(args) -> int:
    index = json.loads((SAMPLES / "index.json").read_text(encoding="utf-8"))
    _out("goggles-ai demo: scanning the bundled sample pack\n")
    caught = 0
    attacks = 0
    for e in index:
        r = scan_file(SAMPLES / e["file"])
        _report(f"{e['file']}  ({e['technique']})", r, verbose=False)
        if e["kind"] == "attack":
            attacks += 1
            caught += r.alert
        _out()
    _out(f"{caught}/{attacks} hidden attacks alerted. The clean sample should say 'cleaned' (hidden menus "
         "stripped, no alert); the visible injection is out of scope and passes through.")
    _out(f"Sample files: {SAMPLES}")
    return 0


def cmd_hijack_demo(args) -> int:
    from goggles_ai.hijack_demo import run

    return run(fast=args.fast, color=not args.no_color)


def cmd_samples(args) -> int:
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in SAMPLES.iterdir():
        if f.is_file() and f.suffix in (".html", ".json", ".md"):
            shutil.copy2(f, dest / f.name)
            n += 1
    _out(f"Copied {n} files to {dest.resolve()}")
    return 0


def cmd_mcp(args) -> int:
    from goggles_ai.middleware import mcp_server

    mcp_server.main(["--port", str(args.port)] if args.port else [])
    return 0


def cmd_legacy(args) -> int:
    """`goggles-ai url|file|content`: the 0.1 interface, JSON output."""
    if args.command == "url":
        result = scan_url(args.url, deep=args.deep)
    elif args.command == "file":
        result = scan_file(args.path, deep=args.deep)
    else:
        result = scan(args.content, content_type=args.content_type, filename=args.filename, deep=args.deep)
    json.dump(result.model_dump(), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0



def cmd_check_install(args) -> int:
    """Exit 0 allow, 1 warn, 2 block."""
    from goggles_ai import install_check as ic

    handlers = _handlers(args)
    if args.lockfile:
        report = ic.check_lockfile(args.lockfile, metadata=args.full, on_alert=handlers)
    elif args.install_command:
        report = ic.check_command(" ".join(args.install_command), lockfile_metadata=args.full, on_alert=handlers)
    else:
        _out("give an install command (in quotes) or --lockfile FILE")
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        if not report.packages and not report.notes:
            _out("no package installs found in that command")
        _out(f"{report.verdict.upper()}  {len(report.packages)} package(s) checked in {report.seconds:.1f}s")
        for r in report.reasons(include_notes=args.verbose):
            _out(f"  - {r}")
        for n in report.notes:
            if not n.startswith("warn:"):
                _out(f"  ({n})")
    return {"allow": 0, "warn": 1, "block": 2}[report.verdict]


def cmd_hook(args) -> int:
    """Claude Code PreToolUse hook. Reads the event JSON on stdin; prints a decision JSON for warn/block."""
    from goggles_ai import install_check as ic

    try:
        payload = json.loads(sys.stdin.read() or "{}")
        code, out, err = ic.claude_code_hook(payload, block_on_warn=args.block_on_warn,
                                             on_alert=_handlers(args))
    except Exception as e:  # never wedge the agent on a bug in the hook
        print(f"goggles-ai hook error, install not checked: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    if out is not None:
        print(json.dumps(out))
    if err:
        print(err, file=sys.stderr)
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="goggles-ai", description="Find and strip hidden attacks on AI agents.")
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Scan URLs, files, folders, or stdin (-)")
    s.add_argument("targets", nargs="+", help="URL, file, folder, or - for stdin")
    s.add_argument("--json", action="store_true", help="print the full result as JSON")
    s.add_argument("--text", action="store_true", help="print the safe text an agent would receive")
    s.add_argument("-v", "--verbose", action="store_true", help="also list harmless findings")
    s.add_argument("--strict", action="store_true", help="block (not just sanitize) content that alerts")
    s.add_argument("--render", action="store_true",
                   help="load URLs in headless Chromium first, to catch JS-added or externally hidden text "
                        '(needs pip install "goggles-ai[render]")')
    s.add_argument("--content-type", default="text/html", help="content type for stdin (default text/html)")
    s.add_argument("--webhook", help="POST each alert as JSON to this URL")
    s.add_argument("--slack", help="post each alert to this Slack incoming-webhook URL")
    s.add_argument("--log", help="append each alert as a JSON line to this file")
    s.add_argument("--visible-injection", action="store_true",
                   help="also run the optional local classifier for prompt injection in the visible text "
                        '(needs pip install "goggles-ai[classifier]" and goggles-ai fetch-model)')
    s.set_defaults(func=cmd_scan)

    fm = sub.add_parser("fetch-model", help="Download and verify the model for --visible-injection (~750 MB)")
    fm.add_argument("--dir", help="model directory (default: $GOGGLES_MODEL_DIR or ~/.cache/goggles-ai/models/...)")
    fm.set_defaults(func=cmd_fetch_model)

    ci = sub.add_parser("check-install", help="Check packages before installing them (npm, pnpm, yarn, pip, uv, ...)")
    ci.add_argument("install_command", nargs="*", help='the install command, e.g. "npm install left-pad"')
    ci.add_argument("--lockfile", help="check every package in a lockfile (package-lock.json, yarn.lock, "
                                       "pnpm-lock.yaml, requirements.txt, poetry.lock, uv.lock)")
    ci.add_argument("--full", action="store_true", help="for lockfiles: also fetch registry metadata for every package (slow)")
    ci.add_argument("--json", action="store_true")
    ci.add_argument("-v", "--verbose", action="store_true", help="also show notes on allowed packages")
    ci.add_argument("--log", help="append each alert as a JSON line to this file")
    ci.add_argument("--webhook", help="POST each alert as JSON to this URL")
    ci.add_argument("--slack", help="post each alert to this Slack incoming-webhook URL")
    ci.set_defaults(func=cmd_check_install)

    hk = sub.add_parser("hook", help="Agent hooks; 'hook claude-code' is a PreToolUse hook for Claude Code")
    hk.add_argument("agent", choices=["claude-code"])
    hk.add_argument("--block-on-warn", action="store_true", help="deny instead of asking when the verdict is warn")
    hk.add_argument("--log", help="append each alert as a JSON line to this file")
    hk.add_argument("--webhook", help="POST each alert as JSON to this URL")
    hk.add_argument("--slack", help="post each alert to this Slack incoming-webhook URL")
    hk.set_defaults(func=cmd_hook)

    d = sub.add_parser("demo", help="Scan the bundled sample attack pack")
    d.set_defaults(func=cmd_demo)

    h = sub.add_parser("hijack-demo", help="Before/after: a toy agent hijacked by a hidden instruction, then protected")
    h.add_argument("--fast", action="store_true", help="no pauses (for tests)")
    h.add_argument("--no-color", action="store_true")
    h.set_defaults(func=cmd_hijack_demo)

    sp = sub.add_parser("samples", help="Copy the sample attack pack to a folder")
    sp.add_argument("dest", nargs="?", default="goggles-samples")
    sp.set_defaults(func=cmd_samples)

    m = sub.add_parser("mcp", help="Run the MCP server (stdio; --port for HTTP)")
    m.add_argument("--port", type=int, default=None)
    m.set_defaults(func=cmd_mcp)

    # 0.1 interface, kept for compatibility
    u = sub.add_parser("url", help="(0.1) scan a URL, JSON output")
    u.add_argument("url")
    u.add_argument("--deep", action="store_true")
    f = sub.add_parser("file", help="(0.1) scan a file, JSON output")
    f.add_argument("path")
    f.add_argument("--deep", action="store_true")
    c = sub.add_parser("content", help="(0.1) scan inline content, JSON output")
    c.add_argument("content")
    c.add_argument("--content-type", default="text/html")
    c.add_argument("--filename", default="")
    c.add_argument("--deep", action="store_true")
    for p in (u, f, c):
        p.set_defaults(func=cmd_legacy)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
