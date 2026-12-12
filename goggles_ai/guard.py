"""Guard: one object that sits between untrusted content and your agent.

    from goggles_ai import Guard, alerts

    guard = Guard(on_alert=alerts.console())
    text = guard.read(page_html, source="https://example.com/post")   # safe text for the model
    text = guard.read_url("https://example.com/post")                 # fetch, scan, return safe text

`read()` returns what a person would see on the page as plain text, with
anything hidden removed. PDF and Word (.docx) bytes work the same way:

    text = guard.read(open("resume.pdf", "rb").read(), source="resume.pdf")
    text = guard.read_file("resume.docx")

It raises `BlockedContent` when the policy says block
(character-level obfuscation, cloaking, a failed fetch, or anything you set
`on_structural_hiding="block"` for). Alerts fire through `on_alert` either way.
"""

from __future__ import annotations

import re
from typing import Optional, Union

from goggles_ai import alerts as _alerts
from goggles_ai.models import ScanPolicy, ScanResult
from goggles_ai.scanner import scan, scan_file, scan_url

_BLOCK_TAGS = ("p", "div", "section", "article", "header", "footer", "main", "aside", "nav", "li", "ul", "ol",
               "h1", "h2", "h3", "h4", "h5", "h6", "tr", "table", "blockquote", "pre", "br", "hr", "figure",
               "figcaption", "dd", "dt", "form", "label")


class BlockedContent(Exception):
    """The content must not reach the agent. `.result` holds the full ScanResult."""

    def __init__(self, result: ScanResult, source: str = ""):
        self.result = result
        self.source = source
        reasons = ", ".join(sorted({t.label for t in result.threats})) or "no sanitized output"
        super().__init__(f"goggles-ai blocked {source or 'content'}: {reasons}")


def to_text(html: str) -> str:
    """Readable text of an HTML document: what a person would read, one block per line."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style", "noscript", "template", "head"]):
        tag.decompose()
    for tag in soup.find_all(_BLOCK_TAGS):
        tag.insert_before("\n")
        tag.insert_after("\n")
    for img in soup.find_all("img"):
        alt = img.get("alt")
        if alt:
            img.replace_with(f"[image: {alt}]")
    text = soup.get_text(" ")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r" *\n[ \n]*", "\n", text)
    return text.strip()


class Guard:
    """Scan untrusted content before an agent reads it, and alert a person when it's an attack."""

    def __init__(self, policy: Optional[ScanPolicy] = None, on_alert: _alerts.Handlers = None,
                 render: bool = False, visible_injection=False):
        """render=True loads URLs in headless Chromium first (needs the [render] extra).

        visible_injection=True adds the optional second layer: a local classifier for prompt
        injection written in plain sight (needs the [classifier] extra and `goggles-ai fetch-model`).
        Its findings are ordinary alerts; to refuse such content, add "visible_prompt_injection" to
        the policy's block_on. Pass a VisibleInjectionClassifier to choose the model directory,
        threshold or how much text is classified.
        """
        self.policy = policy
        self.on_alert = on_alert
        self.render = render
        self.visible_injection = visible_injection
        if visible_injection is True:  # load now, so a missing model fails here, not mid-pipeline
            from goggles_ai.detectors.visible_injection import get_default

            self.visible_injection = get_default()

    # ── full results ──────────────────────────────────────────────────────
    def scan(self, content: Union[str, bytes], content_type: str = "text/html", source: str = "") -> ScanResult:
        return scan(content, content_type=content_type, policy=self.policy, on_alert=self.on_alert, source=source,
                    visible_injection=self.visible_injection)

    def scan_url(self, url: str) -> ScanResult:
        return scan_url(url, policy=self.policy, on_alert=self.on_alert, render=self.render,
                        visible_injection=self.visible_injection)

    def scan_file(self, path: str) -> ScanResult:
        return scan_file(path, policy=self.policy, on_alert=self.on_alert,
                         visible_injection=self.visible_injection)

    # ── one call: safe text for the model ─────────────────────────────────
    def read(self, content: Union[str, bytes], content_type: str = "text/html", source: str = "",
             as_text: bool = True) -> str:
        """Return the content with hidden parts removed (plain text for HTML by default).

        Raises BlockedContent if the policy blocks it.
        """
        result = self.scan(content, content_type=content_type, source=source)
        return self._safe(result, content, source, as_text)

    def read_file(self, path: str, as_text: bool = True) -> str:
        """Scan a file (HTML, text, image, PDF, DOCX) and return its safe text."""
        from pathlib import Path

        result = self.scan_file(path)
        return self._safe(result, Path(path).read_bytes(), str(path), as_text)

    def read_url(self, url: str, as_text: bool = True) -> str:
        result = self.scan_url(url)
        if result.action == "block":
            raise BlockedContent(result, url)
        return self._safe(result, result.sanitized_content or "", url, as_text)

    def _safe(self, result: ScanResult, original: Union[str, bytes], source: str, as_text: bool) -> str:
        if result.action == "block":
            raise BlockedContent(result, source)
        # Documents (PDF/DOCX bytes) always come back as their visible text.
        use_sanitized = result.action == "sanitize" or (isinstance(original, bytes) and result.sanitized_content is not None)
        out = result.sanitized_content if use_sanitized else original
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        out = out or ""
        from goggles_ai.scanner import _document_kind

        is_doc = isinstance(original, bytes) and _document_kind(original, "", source) is not None
        if as_text and not is_doc and ("<" in out and ">" in out):
            return to_text(out)
        return out
