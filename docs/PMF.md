# Product-market-fit scorecard: the first 2–4 weeks

**The question this test answers:** *will a team that runs AI on outsiders' documents adopt goggles-ai and pay for it?* The rest of the kit (POSITIONING.md, site/index.html, OUTREACH.md) exists to get 10 teams to try it. This page says what to count and when to stop.

Run Tier A (HR tech) and Tier B (ingestion and agents) as two separate cohorts, with separate numbers. Deciding which segment has fit is half the point.

## Before week 1 (preconditions)

| Item | Why |
| --- | --- |
| ~~PDF and DOCX hidden-text detection shipped, at least white text, tiny fonts, `w:vanish` and off-page text~~ **Done in v0.4.0** | Tier A can't activate without it |
| ~~False alarms on the *next* blind set under 5%~~ **Met: 1.3% (2/149) on held-out set C**. Not yet measured on real clean resumes | Testers stop using a noisy tool in days |
| Landing page form wired to a real list (needs approval), wheel and TESTERS.md current | So interest isn't lost |

## Funnel (weekly)

| Stage | Definition | Target by week 4 |
| --- | --- | --- |
| Reached | A message was sent (tracking sheet) | 30 |
| Replied | Any human reply | ≥ 9 (30%) |
| Call | 20-minute discovery call held | ≥ 6 |
| Pilot started | Wheel installed in their environment | ≥ 4 |
| **Activated** | Scanned **their own real inputs** (≥ 100 documents or pages) within 7 days of install | ≥ 3 |
| **Weekly use** | Scans running in a pipeline or CI, or ≥ 2 manual sessions a week, in weeks 2 **and** 3 | ≥ 2 |

## Signals that matter more than the funnel

| Signal | How to collect | Go threshold | Kill threshold |
| --- | --- | --- | --- |
| **Found something real** | Their own data had hidden text that goggles-ai flagged and they agreed was an attempt | ≥ 2 of the activated teams | 0 teams after 4 weeks |
| **"Very disappointed"** (Sean Ellis): "How would you feel if you could no longer use goggles-ai?" | Ask at the end of week 2 and 4: very / somewhat / not disappointed | ≥ 40% "very" (directional at n < 10) | < 15% "very" |
| **Paid-pilot yes:** "Would you pay for a 3-month paid pilot at $[X]?" | Ask on the closing call. Count only a named budget or a procurement step, not "maybe" | ≥ 2 yes | 0 yes |
| **False-alarm reports** | Testers send every alert they think is wrong | < 1 per 100 documents | > 5 per 100, or any tester quits over noise |
| **Time to first scan** | From install to the first scan of their own data | Median < 15 min | Median > 1 hour |
| **Pull** | They ask for a feature, an integration or a price without being prompted | ≥ 2 unprompted asks | None |

## Decision at week 4

- **Go (build the business):** at least 2 "found something real", at least 2 paid-pilot yes, and "very disappointed" at 40% or more in at least one segment. Double down on that segment and convert the pilots to paid.
- **Narrow:** signal in one segment only. Drop the other and rewrite the landing page and outreach for the winner.
- **Kill or pivot:** 0 "found something real" **and** 0 paid-pilot yes. The problem may be real in research but rare in customers' data. Before abandoning, consider open-sourcing goggles-ai as a library, contributing it to the OWASP or LLM-ingestion ecosystem, and moving on.

## Interview script (discovery calls, 20 minutes)

1. What does your AI read that outsiders write? Volume per week?
2. Have you ever seen hidden text in those inputs? How did you find it? What happened?
3. What do you do about it today? Rules, manual review, nothing?
4. If a resume, paper or page had hidden text, who should hear about it, and what should happen to it (strip, flag, reject)?
5. Who would own this tool, and what budget would it come from?

Don't pitch until question 5. Write down their exact words: they become the next landing-page copy.

## Pricing hypotheses to test in the pilots (don't announce)

| Segment | Model | Anchor |
| --- | --- | --- |
| HR tech / doc scoring | Per document scanned, or a flat platform fee | $0.5–2 per 1,000 documents, or $1–3k/month |
| Ingestion / agent tools (OEM) | Annual license to embed | $15–50k/year |
| Teams using it directly | Hosted alert history and rules | $200–500/month |

A hosted, paid tier needs separate CVP approval (see `cvp-application.md`). Pilots run on the customer's infrastructure, so they don't.
