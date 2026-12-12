# goggles-ai v0.4.0: one-page brief for security analysts

**What it is.** goggles-ai is a local Python library and CLI that finds text in web pages, emails, PDFs and Word files that a person can't see but an AI model reads. It strips that text before the model sees it, and alerts you when the hidden text looks like an attack.

## Attacks it detects
- **HTML/CSS:** `display:none`, `visibility`, `opacity`, `content-visibility`, `font-size:0`, transparent or background-coloured text, off-screen positioning, `text-indent`, negative margins, zero-size/1 px clipped boxes, `clip`/`clip-path`, `transform` scale, `hidden`, `<template>`, closed `<dialog>`/`<details>`, `<noembed>`, media/canvas fallback text, MathML annotations, unfilled SVG text, iframe `srcdoc` and `data:` embeds.
- **Agent-readable channels**, flagged when they address an AI: comments, `aria-*`, `title`, `alt`, `placeholder`, `data-*`, hidden form values, `<meta>`, `<noscript>`, SVG text, JSON-LD.
- **PDF:** text coloured like the shape under it or covered by a later shape, clipped away, invisible render mode (Tr 3/7), alpha-0 fill, fonts under 2 pt, off-page text, hidden layers; hidden annotations and form fields; instructions in metadata, comments, tooltips and bookmarks.
- **DOCX:** Word's Hidden effect (`w:vanish`), text matching its run/paragraph/cell/page shading, fonts under 2 pt, off-page or hidden text boxes. Covers the body, headers, footers, footnotes and metadata.
- **Also:** invisible Unicode (zero-width, homoglyphs, variation selectors), which is blocked; image metadata and pixel steganography; cloaking by user agent.
- **Out of scope for the core:** visible prompt injection (an optional local classifier flags the loud kind, with many false alarms), text inside images (no OCR), script-built pages unless you use `--render`.

## Where it sits and how it's used
It goes between *fetch/upload* and *the model*: **document → goggles-ai → visible text → LLM / agent**. Each item gets one of three verdicts: `allow`, `sanitize` (hidden parts removed) or `block`.

```bash
goggles-ai scan ./resumes/ --log alerts.jsonl    # folders, URLs, .html .eml .txt images .pdf .docx; exit codes 0/1/2
```
```python
from goggles_ai import Guard, alerts
guard = Guard(on_alert=alerts.slack(SLACK_URL))   # or alerts.webhook(url), alerts.jsonl(path), any callable
text = guard.read_file("resume.pdf")              # visible text only; raises BlockedContent if unsafe
score = my_screener(text)
```
Each alert shows the hidden text, where it was and how it was hidden. A `protect_tool` wrapper is provided for LangChain tools.

## Why it was built
We hid fake qualifications (white text, Word's Hidden font, 1 pt fonts) in 15 middling resumes, as real Chromium PDF, Word DOCX and Word-exported PDF files. An LLM screener (DeepSeek v4.1 flash) went from **0/15 to 15/15** "interview" in every format. After `Guard.read_file`, it went back to **0/15**.

## What it does differently
- **Checks rendering, not wording.** It asks "could a human see this text?" instead of "does this text look like an attack?". Hidden fake qualifications contain no instruction, yet it caught 15/15 in each format.
- **Runs locally and deterministically**, with no model downloads or API calls, and nothing leaves the process. It takes about 5 ms per page (p50 on set C). The agent receives the cleaned text, not just a score.

## Measured results (EVALUATION.md, rounds 4–5)
| Test | Result |
| --- | --- |
| Set C, held out (194 model-written pages, scored once) | **95%** (20/21) of DOM-hidden attacks caught; **1.3%** (2/149) false alarms; 0 false blocks |
| Real-file resumes (45 poisoned, 45 clean) | **45/45** flagged, **0/45** false alarms |
| AgentDojo, InjecAgent, BIPIA payloads hidden in real emails | 88% alerted, **100%** removed; 0/252 clean flagged |
| Real web PDFs, held out (538) / real resumes (118) | **17.7%** / 2.5% flagged (mostly harmless hidden marks: producer watermarks, print slugs, old layers) |

**Known gaps:**
- Real web PDFs still flag too often (17.7% held out). Most of these are text that really is hidden but harmless, so the next step is a quieter policy for producer marks. PDF outlines-as-text, attachments and XFA forms aren't checked.
- Set C misses CSS-class `rgba(…,0)`/`translate` text; samples are small; the same author built detector and tests.

## Install
It isn't on PyPI yet. Install the wheel you were sent, or install from a checkout of the repo:
```bash
python -m venv goggles-trial && source goggles-trial/bin/activate   # Windows: goggles-trial\Scripts\activate
pip install ./goggles_ai-0.4.0-py3-none-any.whl && goggles-ai --help   # or, in the repo: pip install .
```
