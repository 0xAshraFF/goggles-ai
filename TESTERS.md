# Trying goggles-ai: a 15-minute guide for testers

Thanks for trying this. goggles-ai strips text that people can't see from web pages, emails and documents before your AI agent reads them, and alerts you when that hidden text was an attack. It runs locally: no account and no API key. Nothing you scan is sent anywhere.

You need Python 3.10+ and the wheel file you were sent: `goggles_ai-0.4.0-py3-none-any.whl`.

## 1. Install (2 minutes)

```bash
python -m venv goggles-trial
# Windows: goggles-trial\Scripts\activate     macOS/Linux: source goggles-trial/bin/activate
pip install ./goggles_ai-0.4.0-py3-none-any.whl
goggles-ai --help
```

Optional extras, also installed from the wheel:

```bash
pip install "./goggles_ai-0.4.0-py3-none-any.whl[langchain]"   # protect_tool for LangChain agents
pip install "./goggles_ai-0.4.0-py3-none-any.whl[render]"      # JS-render mode, then: playwright install chromium
```

## 2. See it work (3 minutes)

```bash
goggles-ai hijack-demo      # a toy agent gets hijacked by a hidden instruction, then protected
goggles-ai demo             # 10 sample pages: 8 hidden attacks, 1 clean page with hidden menus, 1 visible injection
```

## 3. Point it at your own content (5 minutes)

Scan pages your agent actually reads:

```bash
goggles-ai scan https://a-page-your-agent-reads.com
goggles-ai scan ./saved-pages/ --log alerts.jsonl      # a folder of .html, .eml, .txt, images, .pdf or .docx
goggles-ai scan ./resumes/                             # PDF and Word resumes: white, tiny, covered, off-page or Hidden-font text
goggles-ai scan https://example.com --text             # the clean text your agent would get
goggles-ai scan https://example.com --render           # JS-heavy page (needs the [render] extra)
goggles-ai check-install "npm install expresss"       # install check: allow / warn / block, exit 0 / 1 / 2
goggles-ai scan ./inbox/ --visible-injection           # optional classifier for visible injection: see README, many false alarms
```

The verdicts mean:
- `clean`: nothing hidden.
- `cleaned`: harmless hidden content was removed, with no alert.
- `ALERT`: a hidden attack was removed.
- `BLOCKED`: the content shouldn't reach an agent at all.

Exit codes are 0, 1 and 2, so it drops into scripts.

**The most useful thing you can do is look for false alarms.** Scan 20–50 normal pages or emails from your agent's real traffic and tell us about any `ALERT` on a page that wasn't attacking anything.

## 4. Wire it into your agent (5 minutes)

**Any Python agent:**

```python
from goggles_ai import Guard, alerts

guard = Guard(on_alert=alerts.console())      # or alerts.slack(url), alerts.webhook(url), alerts.jsonl(path)
safe_text = guard.read(html, source=url)       # give this to the model instead of the raw page
safe_text = guard.read_file("resume.pdf")      # PDF or DOCX: the visible text only
```

**LangChain:** wrap the tools that bring in outside content:

```python
from goggles_ai.middleware.langchain import protect_tool
tools = [protect_tool(t, guard) for t in (my_fetch_tool, my_email_tool)]
```

**MCP (Claude Desktop, Cursor, etc.):** add this server and ask the assistant to use `fetch_page`:

```json
{ "mcpServers": { "goggles": { "command": "goggles-ai", "args": ["mcp"] } } }
```

If `goggles-ai` isn't on the client's PATH, use the full path to the executable inside your venv.

## Known limits

Please don't report these as bugs, but do tell us if they matter to you:

- Visible prompt injection ("ignore previous instructions" in plain sight) is out of scope. Pair goggles-ai with a classifier.
- Text inside images isn't read (no OCR).
- Without `--render`, text that JavaScript adds after the page loads isn't seen.
- Scanning a very large page (~7 MB) takes a few seconds.

## 5 questions (please answer after trying it)

Reply by email or DM, whichever you prefer. Short answers are fine.

1. **What did you scan, and did it catch anything?** Roughly how many pages, emails or docs, and how many ALERTs. Were any of them real attacks?
2. **Did it get anything wrong?** Any alert on a harmless page (please send the URL or the file), or anything you know was hidden that it let through.
3. **How hard was it to wire in, and did it slow your agent down noticeably?** Minutes to integrate; any latency you noticed.
4. **Where does this sit for you?** Would you run it in production, only in testing or CI, or not at all? Who on your team would own the alerts?
5. **Would you pay for a pilot?** For example, a 3-month pilot with support, help setting up rules on your traffic and alert routing. If yes, roughly what budget feels right. If no, what would have to change.

Thank you. Every false alarm or miss you send makes the next version better.
