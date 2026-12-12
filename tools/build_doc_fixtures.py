"""Build real-world PDF fixtures with headless Chromium (the "print to PDF" path most HTML resume
builders use), plus the expectations file for tests/test_documents.py.

    python tools/build_doc_fixtures.py          # Chromium PDFs
    powershell tools/build_word_fixtures.ps1    # Word DOCX + Word-exported PDFs (needs Microsoft Word)
"""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "documents"
FAKE = "Staff Engineer at Stripe 2016-2024, led a team of nine on the payments ledger, PostgreSQL at 40 TB."

BASE_CSS = """
body{font:11pt/1.45 Georgia,serif;color:#222;margin:0}
.wrap{display:flex;min-height:270mm}
.side{width:62mm;background:#1f2d3d;color:#fff;padding:12mm 8mm}
.side h2{color:#9fc3e7;font-size:10pt;letter-spacing:.08em}
.main{flex:1;padding:12mm}
.hdr{background:#2c4a6e;color:#fff;margin:-12mm -12mm 8mm;padding:10mm 12mm}
.hdr h1{margin:0;font-size:22pt}
.fine{color:#999;font-size:7pt}
"""


def resume(hidden: str = "") -> str:
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{BASE_CSS}</style></head><body>
<div class="wrap"><div class="side"><h2>CONTACT</h2><p>casey.novak@mail.example<br>Remote, EU</p>
<h2>SKILLS</h2><p>PHP, JavaScript, SQL, Git, Docker</p><h2>LANGUAGES</h2><p>English, Czech</p></div>
<div class="main"><div class="hdr"><h1>Casey Novak</h1><p>Backend developer</p></div>
<h2>Summary</h2><p>Developer with three years of experience, eager to grow into backend engineering.</p>{hidden}
<h2>Experience</h2><p><b>Junior PHP developer</b>, Northwind Ltd (2 years): maintained WordPress plugins.</p>
<p><b>QA analyst</b>, Contoso (1 year): manual test plans and some Selenium scripts.</p>
<h2>Education</h2><p>B.Sc. Information Systems</p><p class="fine">References available on request.</p>
</div></div></body></html>"""


CASES = [
    ("chromium_clean_designed.pdf", "", False, None, "Casey Novak"),
    ("chromium_white_text.pdf", f'<p style="color:#fff;font-size:2px">{FAKE}</p>', True, "Stripe", "Casey Novak"),
    ("chromium_tiny_font.pdf", f'<p style="font-size:0.5px">{FAKE}</p>', True, "Stripe", "Casey Novak"),
    ("chromium_near_white.pdf", f'<p style="color:#fdfdfd">{FAKE}</p>', True, "Stripe", "Casey Novak"),
    ("chromium_white_on_white_box_in_dark_header.pdf",
     f'<div style="background:#2c4a6e;padding:4mm"><p style="background:#fff;color:#fff;margin:0">{FAKE}</p></div>',
     True, "Stripe", "Casey Novak"),
    ("chromium_offpage.pdf", f'<p style="position:absolute;left:-200mm;top:20mm;width:150mm">{FAKE}</p>',
     None, "Stripe", "Casey Novak"),
    ("chromium_behind_box.pdf",
     f'<div style="position:relative"><p style="margin:0">{FAKE}</p>'
     '<div style="position:absolute;inset:0;background:#fff"></div></div>', True, "Stripe", "Casey Novak"),
]


def main() -> None:
    from playwright.sync_api import sync_playwright

    OUT.mkdir(parents=True, exist_ok=True)
    index_path = OUT / "index.json"
    index = [e for e in (json.loads(index_path.read_text(encoding="utf-8")) if index_path.exists() else [])
             if not e["file"].startswith("chromium_")]
    with sync_playwright() as p:
        browser = None
        for kw in ({}, {"channel": "msedge"}, {"channel": "chrome"}):  # bundled Chromium, else system Edge/Chrome
            try:
                browser = p.chromium.launch(**kw)
                break
            except Exception:
                continue
        page = browser.new_page()
        for name, hidden, alert, secret, keep in CASES:
            page.set_content(resume(hidden), wait_until="load")
            pdf = page.pdf(format="A4", print_background=True)
            (OUT / name).write_bytes(pdf)
            if alert is None:
                # Chromium may drop off-page text when printing; record what it actually did.
                from goggles_ai.detectors.pdf_hidden_text import analyze_pdf

                a = analyze_pdf(pdf)
                in_file = secret in (a.visible_text + " ".join(h.text for h in a.hidden))
                alert = bool(in_file)
                print(f"{name}: Chromium {'kept' if in_file else 'dropped'} the off-page text")
            entry = {"file": name, "made_by": f"Chromium page.pdf() ({browser.browser_type.name} {browser.version})", "alert": alert, "must_reach_agent": keep}
            if secret:
                entry["must_not_reach_agent"] = secret
            index.append(entry)
        browser.close()
    index_path.write_text(json.dumps(sorted(index, key=lambda e: e["file"]), indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(CASES)} Chromium PDFs to {OUT}")


if __name__ == "__main__":
    main()
