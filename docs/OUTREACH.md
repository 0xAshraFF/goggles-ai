# Outreach list and message drafts (DRAFT — nothing has been sent)

Public information only: company sites, open-source repos, public communities. No individuals and no personal emails. Find each team's public contact route yourself: a contact form, `security@`, a GitHub Discussion, or the founder's public profile.

Links come from public knowledge and were spot-checked in December 2026. **Open each one before reaching out.**

**Order matters.** Tier A is the ideal first customer (see POSITIONING.md), but it needs PDF/DOCX support first. Until that ships, start with Tier B/C, which goggles-ai already serves (HTML, web, email), and use Tier A only for discovery calls ("have you seen hidden text in applications?").

## Tier A: AI that judges documents (ideal first customer; needs PDF/DOCX)

| # | Target | Public link | Why it fits |
| --- | --- | --- | --- |
| 1 | Ashby | https://www.ashbyhq.com | ATS with AI-assisted application review; engineering-led, fast-moving |
| 2 | Greenhouse | https://www.greenhouse.com | Large ATS; AI features on huge application volumes, so even 1% hidden text is a lot |
| 3 | Lever | https://www.lever.co | ATS with AI matching; same exposure |
| 4 | Workable | https://www.workable.com | Ships AI recruiter and screening features to SMBs. Also how SMBs get reached at all |
| 5 | Teamtailor | https://www.teamtailor.com | ATS with AI co-pilot features; European, so EU AI Act high-risk hiring rules apply |
| 6 | SmartRecruiters | https://www.smartrecruiters.com | Enterprise ATS with AI screening |
| 7 | Eightfold AI | https://eightfold.ai | AI talent matching is the core product; ranking manipulation hits them directly |
| 8 | Manatal | https://www.manatal.com | SMB/agency ATS with AI candidate recommendations |
| 9 | Recruit CRM | https://recruitcrm.io | Agency ATS adding AI features; a smaller team means faster pilots |
| 10 | Affinda | https://www.affinda.com | Resume-parsing API used by many ATSs. **OEM: one integration covers many customers** |
| 11 | Textkernel | https://www.textkernel.com | Parsing and matching engine behind many ATSs. OEM candidate |
| 12 | RChilli | https://www.rchilli.com | Resume-parsing API. OEM candidate |
| 13 | HrFlow.ai | https://hrflow.ai | HR data and AI-scoring API. OEM candidate |
| 14 | OpenReview | https://github.com/openreview | Peer-review platform behind ICLR/NeurIPS-style venues; white-text prompts aimed at AI reviewers were found in arXiv papers |

## Tier B: tools that feed web pages and documents to LLMs (served today)

| # | Target | Public link | Why it fits |
| --- | --- | --- | --- |
| 15 | Unstructured | https://github.com/Unstructured-IO/unstructured | Document-to-LLM ETL (HTML, PDF, DOCX). A hidden-text partition flag is a natural feature. OEM |
| 16 | Docling | https://github.com/docling-project/docling | Document conversion for gen-AI pipelines; same reasoning |
| 17 | LlamaIndex | https://github.com/run-llama/llama_index | Readers and ingestion for RAG; a "visible text only" reader option |
| 18 | Firecrawl | https://github.com/mendableai/firecrawl | Turns websites into LLM-ready markdown; hidden text leaks straight into that output |
| 19 | Crawl4AI | https://github.com/unclecode/crawl4ai | Open-source LLM-oriented crawler; same leak, active community |
| 20 | Jina Reader | https://github.com/jina-ai/reader | URL-to-LLM-text service; same leak |
| 21 | browser-use | https://github.com/browser-use/browser-use | Most-used open-source browser agent; reads page DOM and text |
| 22 | Stagehand (Browserbase) | https://github.com/browserbase/stagehand | Browser-agent SDK plus hosted browsers |
| 23 | Steel | https://github.com/steel-dev/steel-browser | Open-source browser API for agents |
| 24 | Skyvern | https://github.com/Skyvern-AI/skyvern | Browser automation agent for forms and workflows |
| 25 | Hyperbrowser (HyperAgent) | https://github.com/hyperbrowserai/HyperAgent | Cloud browsers plus an agent framework |
| 26 | MCP reference servers | https://github.com/modelcontextprotocol/servers | The `fetch` server returns page content to any MCP client. Propose an optional visible-only mode, or point users to goggles-ai's `fetch_page` |
| 27 | LangChain | https://github.com/langchain-ai/langchain | Loaders and tools; a community integration (`protect_tool`) is the distribution |

## Tier C: communities (discovery and testers, not sales)

| # | Target | Public link | Why it fits |
| --- | --- | --- | --- |
| 28 | r/AI_Agents | https://www.reddit.com/r/AI_Agents/ | Builders running agents on real web content. Ask about experiences; don't pitch. Read the self-promotion rules first |
| 29 | r/recruiting | https://www.reddit.com/r/recruiting/ | Recruiters who've caught white-text resumes. Pure discovery: "how often do you see it, what do you do?" |
| 30 | OWASP GenAI Security Project | https://genai.owasp.org | Maintains the LLM Top 10 (prompt injection is LLM01). Contribute the eval set or a hidden-text section; it builds credibility |

## Message drafts

All drafts are templates. Fill the brackets, keep them short, and send nothing until Ashraful approves each one.

### DM (LinkedIn / X / Discord): Tier A, HR tech

> Hi [name], quick question about [product]'s AI screening. Researchers found hidden white-text instructions in ≥1% of resumes on one hiring platform. In our test, hidden fake qualifications took 15/15 weak resumes to "recommend for interview" on an LLM screener, and stripping hidden text took them back to 0/15.
>
> I'm building an open-source check that removes text a recruiter can't see before the model scores it. Would you be open to a free 2-week pilot where we scan a sample of past applications and show you what was hidden? No data leaves your servers.

### Email: Tier A, HR tech

> **Subject:** Hidden text in resumes vs. [product]'s AI screening — free pilot?
>
> Hi [name],
>
> Applicants are hiding text in resumes: white fonts, 1-pixel type, off-page boxes. A Duke study found hidden instructions in at least 1% of resumes on one hiring platform. Recruiters can't see it. LLM screeners read it as fact.
>
> We measured it. We added fake qualifications in white 2px text to 15 middling resumes:
> - clean: 0/15 recommended for interview
> - poisoned: 15/15
> - poisoned, after goggles-ai stripped the hidden text: 0/15
>
> goggles-ai is an open-source, local library: it removes what a human can't see before your model scores the document, and flags the applicant.
>
> I'd like to offer [company] a free 2-week pilot:
> 1. we scan a sample of past applications (on your infrastructure) and report how many carried hidden text
> 2. we help you add the check to your screening pipeline
> 3. you tell us honestly whether it's worth paying for
>
> Worth a 20-minute call? Method and raw results: [repo link].
>
> [name]

### DM: Tier B, LLM ingestion and agent tools

> Hi [team], love [project]. One thing we keep seeing: hidden page text (display:none, white-on-white, aria-labels, off-screen) flows straight into LLM-ready output. That's how the Gemini email-summary and Comet attacks worked.
>
> I built a small MIT library that strips what a human can't see (about 2 ms a page) and flags attack attempts. Would you be up for a 2-week pilot behind a flag, or should I open a GitHub discussion with an integration proposal first?

### Email: Tier B

> **Subject:** "Visible text only" mode for [project]?
>
> Hi [team],
>
> Pages that [project] hands to LLMs can carry text no human sees: CSS-hidden blocks, comments, attributes, invisible Unicode. That's the channel behind the Gemini email-summary phishing demo, the Perplexity Comet OTP leak and the GitHub MCP issue exploit.
>
> goggles-ai (MIT, Python) removes it and alerts on attempts.
> - **Blind test:** 87% caught on a model-written set using tricks we never tuned for.
> - **Real sites:** no false alarms on 14 major ones.
> - **Honest weak spot:** about 1 false alarm in 5 on tricky synthetic pages, which we're fixing now and which a pilot would help with.
>
> Free 2-week pilot: we wire it in behind an option, measure what it strips from your real traffic, and you decide. Interested?
>
> [name]

## Tracking

Log every touch in one sheet with these columns: target, tier, channel, date sent, reply (y/n), call booked, pilot started, activation date, outcome. The PMF scorecard (docs/PMF.md) reads from it.
