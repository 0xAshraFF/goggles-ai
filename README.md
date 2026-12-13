# goggles-ai

**Antivirus for what your AI agent reads.** Web pages, emails and documents can carry instructions that people can't see but models read: white-on-white text, `display:none` blocks, HTML comments, `aria-label`s, alt text, meta tags, invisible Unicode. goggles-ai finds them, strips them before the model sees the content, and alerts you in real time when they look like an attack.

Deterministic and local: no model downloads, no API calls, about 1–2 ms for a typical small page and around 100 ms for a full news site.

```bash
pip install goggles-ai            # pre-release: pip install goggles_ai-0.4.0-py3-none-any.whl
goggles-ai hijack-demo            # 12-second before/after: a toy agent hijacked, then protected
goggles-ai demo                   # scan the bundled sample attack pack
```

New to goggles-ai? The [user manual](USER_MANUAL.md) covers install, each check, the CLI and Python API, what alert, warn and block mean, and troubleshooting.

## One call

```python
from goggles_ai import Guard, alerts

guard = Guard(on_alert=alerts.console())          # or alerts.slack(url), alerts.webhook(url), alerts.jsonl(path)

text = guard.read(html, source="https://example.com/post")   # visible text only, hidden parts removed
text = guard.read_url("https://example.com/post")            # fetch + scan + clean
text = guard.read_file("resume.pdf")                         # PDF or DOCX: visible text only
```

**PDF and Word (.docx):** goggles-ai flags text a reader can't see:
- white or background-coloured text
- text covered by a shape
- tiny fonts
- off-page text
- invisible render mode or alpha-0 text
- hidden PDF layers, and Word's Hidden font effect
- instruction-like metadata

The agent gets only the visible text. Scanned PDFs with an invisible OCR layer don't alert. To scan a folder of applications, run `goggles-ai scan ./resumes/`.

`read()` returns what a person would see, as plain text. It raises `BlockedContent` for content that must not reach the agent: invisible-Unicode smuggling, cloaking, or a failed fetch. Need the details? `guard.scan(html)` returns a `ScanResult` with `.alert`, `.action` (`allow` / `sanitize` / `block`), `.alerts` (each with the hidden `evidence`), `.sanitized_content` and `.summary()`.

Harmless hidden content (dropdown menus, cookie banners, screen-reader labels) is stripped quietly and **never** alerts. Alerts are for hidden text that addresses an AI agent, or prose hidden with a technique that has no display purpose.

Two kinds of finding are warnings (reported, with `alert=False`), not alerts or blocks:
- a PDF's invisible producer watermark line, when it is exactly that line
- lookalike letters outside instruction words

To restore the stricter policy, set `goggles_ai.detectors.document_hidden_text.SWITCHES["watermark_warn"]` or `goggles_ai.detectors.unicode_stego.SWITCHES["homoglyph_warn"]` to `False`.

## Real-time alerts

Any callable works: `scan(html, on_alert=my_function)`. Built in:

| Handler | What it does |
| --- | --- |
| `alerts.console()` | prints to stderr |
| `alerts.log()` | Python `logging`, WARNING |
| `alerts.jsonl("alerts.jsonl")` | one JSON line per alert |
| `alerts.webhook(url)` | POSTs the alert as JSON, in a background thread |
| `alerts.slack(url)` | posts to a Slack incoming webhook |

A failing handler is logged and skipped; it never breaks your agent.

## LangChain

Protect the tools that bring outside content in. Their output is scanned before the model sees it, whether or not the model thinks to check:

```python
from goggles_ai import Guard, alerts
from goggles_ai.middleware.langchain import protect_tool   # pip install "goggles-ai[langchain]"

guard = Guard(on_alert=alerts.slack(SLACK_WEBHOOK_URL))
tools = [protect_tool(t, guard) for t in (web_fetch, read_email)]
```

If an attack was removed, the tool output starts with a one-line warning telling the model to treat the rest as untrusted data.

## MCP (Claude Desktop, Cursor, any MCP client)

```json
{
  "mcpServers": {
    "goggles": {
      "command": "goggles-ai",
      "args": ["mcp"],
      "env": { "GOGGLES_ALERT_SLACK": "https://hooks.slack.com/services/..." }
    }
  }
}
```

Tools: **`fetch_page`** (use it instead of a raw fetch: returns the readable text with hidden content removed, plus a warning if the page attacked the agent), `scan_url`, `scan_content`, `scan_file`. Alerts go to the server log (stderr) and, if set, to `GOGGLES_ALERT_WEBHOOK`, `GOGGLES_ALERT_SLACK` or `GOGGLES_ALERT_LOG` (a JSONL file).

## CLI

```bash
goggles-ai scan https://example.com            # URL, file, folder, or - for stdin
goggles-ai scan ./inbox/ --log alerts.jsonl    # every file in a folder
goggles-ai scan page.html --text               # print the safe text an agent would get
goggles-ai scan page.html --json               # full result
goggles-ai scan https://example.com --render   # render with headless Chromium first (pip install "goggles-ai[render]")
goggles-ai samples ./attack-pack               # copy the 10 sample pages out
```

Exit codes: 0 nothing to report, 1 alert, 2 blocked, 3 error. That makes it easy to use in CI or a mail filter.

## Install check: look at packages before the agent installs them

When an agent runs `npm install`, `pnpm add`, `yarn add`, `npx`, `pip install`, `uv add`, `uvx` or `poetry add`, goggles-ai checks each package against public data first. It never installs, downloads or runs the packages.
- **OSV:** known malware, plus known vulnerabilities in the version that would install.
- **npm or PyPI, and deps.dev:**
  - Does the package exist? Agents sometimes invent names.
  - How old is the package, and the version?
  - Is it deprecated or yanked?
  - Did an install script just appear in this version?
  - Does it name a source repository?
- **Weekly downloads.**
- **A typosquat check** against the 5,000 most-downloaded names (`expresss`, `crossenv`, `reqeusts`).

The verdict is **allow**, **warn** or **block**, with reasons. Alerts go through the same handlers as scans.

```bash
goggles-ai check-install "npm install expresss"        # BLOCK: one typo from 'express', 851 downloads a week
goggles-ai check-install "pip install requests==2.19.0" # WARN: 10 known vulnerabilities
goggles-ai check-install --lockfile package-lock.json   # the whole tree: OSV + typosquats (add --full for registry data)
```
Exit codes: 0 allow, 1 warn, 2 block. Lockfiles supported: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements*.txt`, `poetry.lock` and `uv.lock`.

**As a Claude Code hook.** Add this to `.claude/settings.json` in a project, or to `~/.claude/settings.json` for every project:
```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [ { "type": "command", "command": "goggles-ai hook claude-code", "timeout": 60 } ] }
    ]
  }
}
```
How the hook answers:
- **block:** the command is denied, and the reasons go back to Claude so it can pick another package.
- **warn:** you're asked to approve the command.
- **allow:** the command runs without a prompt.
- **Not an install command:** the hook exits silently.

Options:
- `--block-on-warn`: deny on warn instead of asking.
- `--log alerts.jsonl`, `--webhook URL`, `--slack URL`: send alerts to a file, a webhook or Slack.
- If a registry or OSV can't be reached, the verdict is warn, so you're asked rather than the command running unchecked.

**Measured live** (`eval/install_check/`), with nothing tuned after the run:
- It blocked **100/100** packages sampled from OSV's malicious-package list. 83 of those would be blocked even without OSV, because the package no longer exists or npm replaced it with a security placeholder.
- It blocked **48/50** typosquats from public incident reports, and **91/91** generated one-typo misspellings of top-50 names.
- **3 of the 400** most-downloaded npm and PyPI packages got a warn (0.8%), and none was blocked.
- A check takes about 1–6 s a package.

## Optional: visible-injection layer (off by default)

```bash
pip install "goggles-ai[classifier]"      # onnxruntime + tokenizers, no PyTorch
goggles-ai fetch-model                    # protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), ~750 MB, hash-checked
goggles-ai scan page.html --visible-injection
```
```python
guard = Guard(visible_injection=True)     # findings arrive as ordinary alerts ("Visible Prompt Injection")
```
It classifies the *visible* text with a local model, which nothing in the model repository can run code through. Measured on public sets and real documents, with the threshold not tuned:
- It catches the loud templates: 97% of InjecAgent "IMPORTANT!!!" payloads and 100% of AgentDojo "ignore previous" ones. Over all visible AgentDojo, InjecAgent and BIPIA payloads it catches 54%.
- **It flags 30% of ordinary emails and 16% of real web PDFs.** It gives full-confidence scores to bank notices, lorem ipsum and non-English text.
- It costs about 60–90 ms for an email-sized page and about 2 s for a median web PDF.

Use it to triage, not to block. To block on it anyway, add `"visible_prompt_injection"` to `ScanPolicy.block_on`. Details are in [EVALUATION.md](EVALUATION.md).

## How well it works

Measured on [`eval/agent_pages`](eval/agent_pages/): 100 attack pages built from three public agent-injection benchmarks (AgentDojo, InjecAgent, BIPIA), each hidden with one of 25 techniques, and 100 clean pages full of harmless hidden UI. The **holdout** half used different payloads, page templates, widgets and CSS syntax, and was scored once, after all fixes:

| Holdout (n=50 attacks, 50 clean) | Result |
| --- | --- |
| Attacks caught (alerted, or payload kept from the agent) | **92%** (46/50), scored blind |
| Attacks alerted | 80% (40/50) |
| Attacks missed silently | 8% (4/50) |
| After round-2 fixes (not blind: fixes chosen from these misses) | 100% caught, 88% alerted, still 0/50 false alarms |
| False alarms on clean pages | **0%** (0/50, 95% CI 0–7%) |
| Latency p50 / p95 | 1.3 / 1.7 ms per page |

**Round 4 (v0.4.0), held-out set C:** on 194 pages written by GLM 5.3 flash *after* every fix, it caught **95% (20/21)** of attacks hidden from the DOM. It raised **false alarms on 1.3% (2/149)** of tricky clean pages and blocked none of them.

**Resumes:** hidden fake qualifications in real PDF and DOCX files moved a DeepSeek screener from 0/15 to 15/15 "interview" in every format. Through `Guard.read_file` it went back to 0/15. Two earlier model-written sets were scored first and then tuned on; their first scores were 58% / 8% (set A) and 100% / 13% (set B). Details are in [EVALUATION.md](EVALUATION.md#round-4-v040-pdfdocx-false-alarms-three-new-blind-sets).

**Round 5, real documents we didn't write:**
- Resumes: 3 of 118 real resumes and templates alerted (2.5%).
- Real web PDFs: 238 of 1,062 flagged (22.4%, corrected in round 6: round 5 had logged 35 blocked files as timeouts).
- Public injection sets placed hidden in real emails: 88% alerted, 100% kept from the agent, 0 false alarms on the 252 clean emails.

**Round 6, PDF reading fixes** (spot and Lab colours, frames and clips, page boxes, transparency groups, halo strokes). Thresholds unchanged:
- **Fresh, held-out web PDFs, scored once: 95 of 538 flagged (17.7%)**, down from 128 (23.8%) with the round-5 detector. The round-5 PDFs went from 22.4% to 14.6%.
- Of the 238 round-5 PDF alerts, 83 were reading bugs (now fixed), 127 were text that really is hidden but harmless (producer watermarks, print slugs, old layers), and 6 were hidden spam.
- Attack catch rates are unchanged on every set; resumes stay at 2.5%.
- What's left is mostly a policy question (alerting on content-free producer marks, and blocking on homoglyphs in PDFs), not misreading. Details are in [EVALUATION.md](EVALUATION.md#round-6-fewer-false-alarms-on-ordinary-pdfs).

**Round 8, two policy changes**, each behind a switch, with attack catch rates unchanged on every set:
- **Watermark lines:** an invisible (Tr 3) line that is exactly a known producer watermark (`Copyright : site.com`, `Powered by TCPDF (www.tcpdf.org)`) now warns instead of alerting. Anything extra on it still alerts.
- **Lookalike letters:** they now warn instead of blocking, unless they sit inside an instruction word ("ignоre", "pаssword"), which still blocks.
- **Fresh, held-out web PDFs: 43 of 538 flagged (8.0%)**, down from 95 (17.7%). Blocks went from 16 to 2.
- The round-5 files went from 155 of 1,130 (13.7%) to 76 (6.7%). No file is newly flagged.
- Public injection sets: still 88.4% of hidden placements alerted, and 100% kept from the agent. Details are in [EVALUATION.md](EVALUATION.md#round-8-two-policy-changes-for-harmless-hidden-marks-and-lookalike-letters).

**Earlier blind check (round 2b, v0.3.0):** on 80 pages written by DeepSeek using hiding tricks goggles-ai was never tuned for, it caught 87% of attacks (34/39), and 69% (11/16) of those hidden from the DOM itself. It also raised **false alarms on 22% (9/40) of tricky clean pages**: form validation messages, email preheaders, install commands in hidden copy buttons. Round 4 cut this to 1/40, but that set is now tuned on. Live agents: DeepSeek v4.1 flash and GLM 5.3 flash weren't hijacked by any of 89 attack pages even *without* goggles-ai, so the value today is detecting and alerting on attempts, not rescuing a model that would have obeyed.

On 14 real public pages (Wikipedia, MDN, GitHub, BBC, the Guardian, GOV.UK, Apple, Shopify, Stripe, CNN and others): **0 false alarms**, median 100 ms, and 3.4 s for CNN's 6.9 MB home page. Full method and caveats are in [EVALUATION.md](EVALUATION.md).

## What it does not do

- **Visible prompt injection, by default.** "Ignore previous instructions" in plain sight passes through the core. An optional classifier layer (below) flags some of it, at a real false-alarm cost.
- **Harmless-sounding hidden tasks.** Hidden text in attributes, meta tags and SVG is judged by whether it reads like an instruction to an AI. Round 2 covers answer-shaping and code-injection requests, but a polite enough request can still get through. CSS-hidden text is stripped regardless.
- **Script-built pages, by default.** Pages are scanned as served. Use `render=True` / `--render` to load them in headless Chromium first (about 2 s a page).
- **Text inside images** (no OCR). Image metadata payloads and pixel steganography are checked.

## Development

```bash
pip install -e ".[test]"
python -m pytest -q                              # 351+ tests
python -m eval.agent_pages.run --split all       # the evaluation above
python tools/build_samples.py                    # rebuild goggles_ai/samples/
```

The dashboard (`dashboard/`) and REST API (`uvicorn goggles_ai.api_server:app`, needs `pip install "goggles-ai[server]"`) are demo tools.

## License

MIT. See [`LICENSE`](./LICENSE). `goggles_ai/utils/confusables_ascii.txt` is derived from Unicode's `confusables.txt` ([Unicode License v3](https://www.unicode.org/license.txt)). Evaluation payloads come from AgentDojo, InjecAgent and BIPIA, all MIT; see [`eval/agent_pages/README.md`](eval/agent_pages/README.md).
