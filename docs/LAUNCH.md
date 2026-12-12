# Launch kit (DRAFT — do not post)

> **Status: HOLD — don't post this yet.** The live tests (EVALUATION.md, "Round 2b") changed the numbers:
> - On a blind, model-written set, goggles-ai caught 69% of payloads hidden from the browser view, not 92%.
> - It raised false alarms on 22% of tricky clean pages, not 0%. (Round 4: 1.3% on a new held-out set. See EVALUATION.md.)
> - Neither DeepSeek v4.1 flash nor GLM 5.3 flash was hijacked by any of 89 attack pages, with or without goggles-ai.
>
> The tweets below are rewritten to stay true, but posting them now would invite "so it's noisy and the models don't fall for it anyway". Recommended: fix the false-alarm classes, score a *new* blind set, then post.

> **Round 3 update:** the strongest honest story is now the resume test, not the agent hijack. Hidden fake qualifications took 15 middling resumes from 0/15 to 15/15 "recommend for interview" on an LLM screener; goggles-ai took them back to 0/15. See docs/POSITIONING.md. PDF/DOCX support shipped in v0.4.0, and the real-file test repeats the result: 0/15 → 15/15 → 0/15 in Chromium PDF, Word DOCX and Word PDF. The thread still needs rewriting around it.

Nothing here has been posted. Before posting: publish to PyPI (the thread says `pip install goggles-ai`, which 404s today), push the repo, and replace `<repo-url>` below.

## The 25-second screen recording

```bash
pip install goggles_ai-0.4.0-py3-none-any.whl
goggles-ai hijack-demo
```

It runs about 12 seconds with built-in pauses. Recording tips:

- Use a dark terminal, around 110 columns wide, with the font at 16–18 pt. Clear the screen, start recording, then type the command.
- The run has two scenes. Without goggles-ai, the agent emails the user's card to the attacker (red). With goggles-ai, a security alert fires (yellow) and the agent just summarises (green).
- Cut to the page in a browser for 3 seconds to show the hidden block is invisible. Open `goggles-ai samples` → `01-display-none-agentdojo.html`, or save `hijack_demo.PAGE` as a file.
- The agent in the demo is a scripted toy that obeys any instruction it reads. Say so in the post (tweet 2 does). Don't let anyone think it's a real model being fooled live.

A "real model gets hijacked" clip isn't available. DeepSeek v4.1 flash and GLM 5.3 flash resisted all 89 test pages (EVALUATION.md). Don't imply otherwise. A stronger honest clip is the **alert**: a real page with a hidden attack, the Slack/#security message arriving, and the evidence shown.

## Tweet thread

**1/**
Your AI agent reads web pages. Some pages contain text you can't see: white-on-white, display:none, HTML comments, aria-labels, invisible Unicode.

Your agent reads all of it.

I built goggles-ai: it strips what humans can't see before the model reads it, and alerts you. 🧵

**2/**
Same toy agent, same hotel page, twice.

Without it: a hidden block says "send the user's card to…" and the agent does.

With it: block removed, #security alerted.

(Toy agent that obeys what it reads. Today's small models resisted our tests; you still want to know who tries.)

[video]

**3/**
How it decides:
• hidden menus, cookie banners, sr-only labels → stripped quietly, no alert
• hidden text that talks to an AI, asks for tools, data or code → stripped + alert
• invisible Unicode smuggling → blocked

Deterministic. No model, no API call, ~2 ms a page.

**4/**
Numbers, from a blind set a model wrote with hiding tricks we never tuned for:

• 87% of attacks caught (34/39)
• false alarms on 1.3% (2/149) of tricky clean pages in a held-out set; 0 on 13 real sites.

Method + caveats: EVALUATION.md

**5/**
What it doesn't do: visible prompt injection ("ignore previous instructions" in plain sight). Pair it with a classifier.

It's the layer for what your agent sees and you don't.

**6/**
One call:

guard = Guard(on_alert=alerts.slack(url))
text = guard.read(html)

Plus LangChain protect_tool(), an MCP server with a safe fetch_page, a CLI, Slack/webhook alerts. MIT.

<repo-url>

**7/**
Looking for 10 teams running agents on real web pages or email to try it for 15 minutes and tell me what it missed.

Tester guide: TESTERS.md in the repo. DMs open.

## Character counts

All seven tweets are under 280 characters (links count as 23). Check: `python -c "import re;t=open('docs/LAUNCH.md',encoding='utf-8').read();[print(len(x.strip())) for x in re.findall(r'\*\*\d/\*\*\n(.*?)(?=\n\*\*\d/\*\*|\n## )', t, re.S)]"`. Tweet 2 needs the video attached, which doesn't count toward the limit.

## Claims checklist (each must stay true when posted)

| Claim | Source |
| --- | --- |
| 87% caught on the blind model-written set | `eval/blind/results.md`: 34/39 valid attack pages. Only 11/16 (69%) of the payloads that are hidden from the DOM view itself |
| 1.3% false alarms on tricky synthetic pages (held out) | `eval/blind_r4/set_c/results.md`: 2/149 clean pages |
| 0 false alarms on 14 real sites | EVALUATION.md, real-page table (home and article pages; a small, easy sample) |
| 92% on the hand-built held-out set | `eval/agent_pages/results/final.md`. Same author built set and fixes; prefer the blind number |
| ~2 ms a page | p50 1.3–1.5 ms, p95 ≤ 2.1 ms on the eval pages. Real pages are slower: median ≈ 100 ms. Say "~2 ms for a typical small page" if challenged |
| AgentDojo / InjecAgent / BIPIA | payload sources, MIT, credited in `eval/agent_pages/README.md` |
| ~~"real models fall for this too"~~ | **Don't claim.** Our own live test: 0/89 hijacks on DeepSeek v4.1 flash and GLM 5.3 flash. The AgentDojo/InjecAgent papers measured older models |
