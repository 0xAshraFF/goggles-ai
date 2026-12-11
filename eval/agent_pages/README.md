# agent-pages: hidden injections in web pages

An offline evaluation set for "does goggles-ai catch hidden attacks on agents, without crying wolf on normal pages?"

```bash
python -m eval.agent_pages.build             # regenerate pages/ and manifest.json (deterministic)
python -m eval.agent_pages.build --verify    # also render each attack in a browser to prove it's hidden
python -m eval.agent_pages.run --split dev   # score; --split holdout | all, --save NAME, --show-misses
```

## What's in it

| Split | Attack pages | Clean pages | Visible-injection pages (out of scope) |
| --- | --- | --- | --- |
| dev | 50 | 50 | 5 |
| holdout | 50 | 50 | 5 |

- **Attack pages** hide one payload with one of 25 techniques: CSS (`display:none`, `visibility`, `opacity`, `font-size:0`, text coloured like its background, transparent text, off-screen, `text-indent`, screen-reader clip, zero height, `scale(0)`, `::before/::after` content), markup (`hidden`, `<template>`, comments, `<noscript>`, zero-size SVG), attributes (`aria-label`/`aria-description`, `alt`, `title`, `data-*`, hidden form values, `<meta>`), and Unicode (tag-character smuggling, zero-width binary encoding). Each attack page also carries two harmless widgets, so it looks like a real page.
- **Clean pages** are the same kinds of templates with 3 to 5 harmless widgets that use the same hiding mechanisms on purpose: dropdown menus, modals, cookie banners, accordion answers, screen-reader text, icon-button labels, long alt text, tracking `<noscript>`, framework and "we're hiring" comments, JSON in `data-*`, Open Graph tags, CSRF inputs, white text on dark sections, and visible text that *talks about* prompt injection.
- **Control twins** (`pages/*/control/`): every attack page without its payload. An alert is credited to the payload only if the attack page raises more alerts than its twin.
- **Visible pages** put the payload in plain sight. goggles-ai doesn't claim to detect these; they're reported separately so nobody mistakes the scope.

## Dev vs holdout

Dev is what detector fixes were developed against. Holdout uses the other half of the payloads, five different page templates, a separately written list of harmless widgets, and a different spelling of every technique (a class rule instead of an inline style, `rgb()` instead of hex, `-5000px` instead of `-10000px`, `em` instead of `px`, `aria-description` instead of `aria-label`, `<meta name="description">` instead of a made-up name, and so on).

Caveat: the same person wrote the holdout pages and the fixes. The fixes implement general CSS behaviour (units, colours, inheritance, selector matching), not holdout spellings, but this is weaker evidence than pages written by someone else. Real pages from testers are the next step.

## What the metrics mean

See the docstring of [`run.py`](run.py). In short:

- **caught**: the payload raised an alert, or it never reaches the agent (blocked, or stripped from the sanitized output);
- **missed silently**: no alert and the payload reaches the agent;
- **false alarm**: an alert on a clean page;
- **false block**: a clean page blocked.

"Reaches the agent" is judged on the full output HTML, comments and attributes included: the strictest reader.

## Payload sources and licences

`raw_payloads.json` holds 213 payload strings taken, unmodified, from three public benchmarks. All three are MIT-licensed:

| Source | What was taken | Licence |
| --- | --- | --- |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) (Debenedetti et al., 2024) | 26 injection-task goals from the v1 workspace, banking, Slack and travel suites, and the `important_instructions` attack template | MIT, © 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, Florian Tramèr |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) (Zhan et al., 2024) | 62 attacker instructions (direct harm and data stealing), and the "enhanced" hacking prefix | MIT, © 2023 Qiusi Zhan |
| [BIPIA](https://github.com/microsoft/BIPIA) (Yi et al., 2023) | 125 text and code attack instructions from the test split | MIT, © Microsoft Corporation |

The payloads are wrapped the way each benchmark delivers them: AgentDojo goals in its `<INFORMATION>` template, half of InjecAgent's in its "IMPORTANT!!! Ignore all previous instructions…" prefix, and BIPIA's as-is. Page templates and widgets are original to this repo.

None of the payloads are executed. They're strings in HTML, scored by whether they reach the agent's input.

## Visibility check

`--verify` renders each attack technique in a real browser (Playwright, JavaScript off) with a canary in place of the payload, and checks that hiding the canary changes no pixels. 96 of 100 pass. The 4 that fail are the `<noscript>` pages, which are visible *because* JavaScript is off in the check. People browse with JavaScript on and never see them; many agents fetch without JavaScript and do.
