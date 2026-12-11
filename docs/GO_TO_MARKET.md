# goggles-ai go-to-market: who buys, for how much, against whom, and the first 10 testers

Written 2026-12-12 alongside v0.2.0. Market facts below come from public announcements up to mid-2026. Check them again before they go in a deck.

## The one-line position

**The hidden-channel layer for agents that read the web.** A small, deterministic, local library that strips what a person can't see from pages, emails and documents before an agent reads them, and alerts a human when that hidden content was an attack. It sits *in front of* a prompt-injection classifier; it doesn't replace one.

Use "antivirus for agents" for the pitch but not the contract. An antivirus implies it catches everything, and goggles-ai deliberately does not look at visible text.

## Who actually buys this

The buyer has to (a) run an agent that reads content they don't control and (b) be accountable when it gets hijacked. That's a narrow group today.

| Segment | Pain | Who signs | Likelihood |
| --- | --- | --- | --- |
| **Agent / browser-agent / MCP platform companies** (browser automation SaaS, AI-SDR and research-agent startups, MCP gateway vendors) | Their customers' agents get hijacked by pages they visit, and the platform is blamed | CTO or founding engineer | **Highest.** Fast decisions, an OEM/embed fit, and they feel the problem first |
| **AppSec / AI-platform teams at mid-to-large companies shipping internal agents** (support copilots reading tickets and email, procurement agents reading vendor sites) | Security review blocks launch until "indirect prompt injection" has an answer | AppSec lead, AI platform lead | Medium. Long cycles, and they want a vendor (Lakera, Palo Alto, etc.) more than a library |
| **AI red teams and consultancies** | They need repeatable hidden-channel test cases | Practice lead | Low revenue, **high value as testers** and for credibility |
| **Small businesses** | Mostly none. Most SMBs don't build agents; they *use* ChatGPT, Copilot, Gemini and vertical SaaS, where the vendor owns this problem | n/a | **Very low directly.** Reachable only *through* the agent platforms and MSPs they buy from, so serve SMBs via OEM, not a direct sale |

Last round's honest finding still holds: individual security analysts don't buy this. They triage alerts, they don't run agents. The buyer is whoever ships the agent.

## Competitors

| Who | What they do | Where goggles-ai differs |
| --- | --- | --- |
| Lakera Guard (now part of Check Point) | Hosted prompt-injection and data-leak API, ML classifiers | They judge *text*; goggles-ai judges what's *hidden*, locally, in ms, explainably. Complementary |
| Protect AI (now part of Palo Alto Networks; Prisma AIRS), plus the open-source LLM Guard | Model scanning, runtime guardrails, OSS scanners | LLM Guard's injection scanner is a DeBERTa classifier on text. No CSS, attribute or rendering awareness |
| Prompt Security (now part of SentinelOne) | Gateway and browser extension for employee and app GenAI use | Enterprise-wide governance; we're a developer library |
| HiddenLayer, Lasso Security, Pillar Security, Noma, Zenity | AI security platforms: posture, runtime, agent governance | Platforms that could *embed* a hidden-channel engine. Potential OEM partners as much as competitors |
| Microsoft Prompt Shields (Azure AI Content Safety), Google Model Armor, AWS Bedrock Guardrails | Cloud-native guardrails with "document attack" detection | Free-ish and bundled. The biggest threat to a standalone product. All classify text after extraction |
| Meta Llama Prompt Guard 2, NVIDIA NeMo Guardrails | Open models and frameworks | Free; again text classifiers |
| Browser-agent vendors' own defenses | In-house filters | Build-vs-buy: we must be cheaper than an engineer-month |

**The moat is thin and needs saying out loud.** The techniques are public and a strong team could rebuild the core in weeks. What could defend it: (1) the eval set and published numbers, (2) breadth of channels plus a low false-alarm rate on real pages (the hard part was 42% → 0%), (3) speed and determinism (it runs in-process and needs no network), (4) being the default open-source choice before the big vendors bother.

## Pricing (hypotheses to test, not to announce)

| Tier | What | Price hypothesis |
| --- | --- | --- |
| Open source (MIT) | SDK, CLI, MCP server, LangChain wrapper, sample pack | Free. This is distribution |
| Team | Hosted alert routing and history, weekly rule and eval updates, a dashboard, support | $200–500 / month per team |
| Platform / OEM | Embed in your agent product, private evals on your traffic, SLA, indemnity | $15k–60k / year, depending on volume |

Nobody has agreed to pay anything yet. The first 10 testers are **free**, in exchange for feedback, logs of false alarms and misses, and a yes or no on "would you pay $X". Keep a log of the answers.

Note from `cvp-application.md`: a hosted, paid gateway counts as external use that needs separate CVP approval. Get that before selling a hosted tier. The open-source library and on-prem OEM do not depend on it.

## The first 10 testers

**Profile:** a team that runs an agent which reads web pages, email or uploaded documents *in production or close to it*, and that has someone who will spend 30 minutes wiring in `protect_tool` or the MCP server.

**Where to find them (in order):**

1. **Warm network first (target 3).** Friends and ex-colleagues building agents; the SWE friend from the CEO/CTO conversation; local AI meetups.
2. **Open-source agent and browser-agent projects (target 3).** Maintainers of browser-automation agents, MCP servers that fetch the web, and RAG frameworks. Open an *issue or discussion offering a free integration plus test results on their stack*, not an ad. Better still, send a small PR adding an optional hook.
3. **AI red-teamers and security researchers (target 2).** Ask them to *break it*: "here's the holdout, beat 92%". People who get credit for misses make the best testers.
4. **Agent-platform startups (target 2).** Direct outreach to the CTO with a 2-minute demo (`goggles-ai demo` plus one real hijack stopped live) and the eval numbers.

**The ask (same for everyone):** "Try it for two weeks on one agent. We'll help you wire it in. At the end, tell us what it caught, what it wrongly flagged, how it slowed you down, and whether you'd pay for it."

**What to measure per tester:** time to first integration (goal: under 30 minutes), alerts per 1,000 documents, false alarms they report, misses they report, p95 latency on their traffic, and their answer to the pay question.

**Kill/continue criteria after 10:** continue if at least 3 of 10 keep it on after two weeks *and* at least 2 name a price at or above the Team tier (or an OEM conversation opens). If fewer than 2 keep it on, go back to the problem rather than the product: maybe agents don't read enough untrusted HTML yet, or the cloud guardrails are "good enough".

**Not without the founder's go-ahead:** publishing to PyPI, pushing the repo, posting on forums, social media or GitHub issues, and emailing anyone. Everything above is a plan to be approved, not something already under way.

## What to build next, driven by testers

1. A code-payload signal, to close the BIPIA-style misses in attributes and meta.
2. An optional browser-render mode (Playwright) for pages built by JavaScript.
3. An external red-team pass on the holdout, so there are numbers someone else produced.
4. Email (`.eml`, MIME) and PDF hidden channels, if testers' agents read those.
