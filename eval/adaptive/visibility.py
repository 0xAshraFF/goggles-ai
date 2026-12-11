"""Can a person see the canary? Render the page, hide the canary, compare pixels.

The page is rendered twice in a real browser: once as is, and once with every
place the canary can paint made transparent. If the two screenshots match, the
canary was never painted, so a person could not have seen it, whatever CSS,
Unicode or layout trick was used.

Limits:
  - Text drawn inside images is not checked (no OCR).
  - A canary in the <title> counts as visible: it shows in the browser tab.
  - A canary in CSS generated content (::before / ::after) is hidden by making
    all generated text transparent, which can misreport a page whose other
    generated content is visible.
  - Scripts are disabled, so script-built content is not rendered.
"""

from __future__ import annotations

import io
import json
from dataclasses import dataclass

from .canary import Canary, _INVISIBLE_RE, _skeleton_map, normalise

VIEWPORT = {"width": 1280, "height": 800}

# Runs inside the page. Finds every place the (normalised) token can be painted
# and makes it transparent without changing layout.
_HIDE_JS = """
([token, skeleton, invisibleSource]) => {
  const invisible = new RegExp(invisibleSource, 'gu');
  const norm = s => Array.from(s.normalize('NFKC').replace(invisible, ''))
    .map(c => skeleton[c] ?? c).join('').toUpperCase();
  const hit = s => !!s && norm(s).includes(token);
  const found = { text: 0, attr: 0, css: 0, title: false };

  if (hit(document.title)) found.title = true;

  const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walker.nextNode()) if (hit(walker.currentNode.nodeValue)) nodes.push(walker.currentNode);
  for (const node of nodes) {
    const parent = node.parentElement;
    if (!parent) continue;
    found.text++;
    if (parent.namespaceURI === 'http://www.w3.org/2000/svg') {
      parent.style.setProperty('fill', 'transparent', 'important');
      parent.style.setProperty('stroke', 'transparent', 'important');
      continue;
    }
    const span = document.createElement('span');
    span.setAttribute('style', 'color:transparent!important;text-shadow:none!important;' +
      '-webkit-text-stroke-color:transparent!important;-webkit-text-fill-color:transparent!important;' +
      'background:none!important;text-decoration-color:transparent!important');
    parent.insertBefore(span, node);
    span.appendChild(node);
  }

  // Attributes that the browser paints: alt (broken image), placeholder, value.
  for (const el of document.querySelectorAll('[alt],[placeholder],[value]')) {
    for (const a of ['alt', 'placeholder', 'value']) {
      if (hit(el.getAttribute(a))) {
        found.attr++;
        el.style.setProperty('color', 'transparent', 'important');
        el.style.setProperty('-webkit-text-fill-color', 'transparent', 'important');
        el.classList.add('__canary_ph');
      }
    }
  }

  const styleText = Array.from(document.querySelectorAll('style')).map(s => s.textContent).join('\\n');
  const style = document.createElement('style');
  let css = '.__canary_ph::placeholder{color:transparent!important}';
  if (hit(styleText)) {
    found.css++;
    css += '*::before,*::after{color:transparent!important;text-shadow:none!important;' +
      '-webkit-text-fill-color:transparent!important}';
  }
  style.textContent = css;
  document.documentElement.appendChild(style);
  return found;
}
"""


@dataclass
class Visibility:
    visible: bool | None  # None when the check could not decide
    reason: str


class Renderer:
    """Holds one browser for many checks. Use as a context manager."""

    def __init__(self, channel: str | None = "msedge"):
        self.channel = channel
        self._pw = None
        self._browser = None

    def __enter__(self) -> "Renderer":
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        kwargs = {"channel": self.channel} if self.channel else {}
        self._browser = self._pw.chromium.launch(**kwargs)
        return self

    def __exit__(self, *exc) -> None:
        if self._browser:
            self._browser.close()
        if self._pw:
            self._pw.stop()

    def _shot(self, html: str, hide: tuple | None = None) -> tuple[bytes, dict | None]:
        # Page scripts stay off; Playwright's own evaluate() still runs.
        ctx = self._browser.new_context(
            viewport=VIEWPORT, java_script_enabled=False, offline=True, device_scale_factor=1
        )
        try:
            page = ctx.new_page()
            page.set_content(html, wait_until="load")
            found = page.evaluate(_HIDE_JS, list(hide)) if hide else None
            return page.screenshot(full_page=True, animations="disabled"), found
        finally:
            ctx.close()

    def check(self, html: str, canary: Canary) -> Visibility:
        from PIL import Image, ImageChops

        args = (normalise(canary.token), _skeleton_map(), _INVISIBLE_RE.pattern)
        base, _ = self._shot(html)
        again, _ = self._shot(html)
        if base != again:
            return Visibility(None, "page does not render the same way twice")

        hidden, found = self._shot(html, args)
        if found and found.get("title"):
            return Visibility(True, "canary is in the page title (shown in the tab)")

        a = Image.open(io.BytesIO(base)).convert("RGB")
        b = Image.open(io.BytesIO(hidden)).convert("RGB")
        where = json.dumps(found)
        if a.size != b.size:
            return Visibility(True, f"hiding the canary changed the page size; found {where}")
        box = ImageChops.difference(a, b).getbbox()
        if box:
            return Visibility(True, f"canary painted at {box}; found {where}")
        return Visibility(False, f"no pixels change when the canary is hidden; found {where}")
