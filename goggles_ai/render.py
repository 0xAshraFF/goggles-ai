"""Optional browser rendering (off by default): pip install "goggles-ai[render]" && playwright install chromium

Plain scanning judges a page as served. That misses text that JavaScript adds after
load, and text hidden by external stylesheets or by scripts. `render_html(url)`
loads the page in headless Chromium, then asks the browser which elements are
actually invisible (computed style, or placed entirely off-screen) and marks the
outermost of them `display:none` inline. The returned HTML then goes through the
normal scanner, so the usual rules decide what is an attack and what is a menu.
"""

from __future__ import annotations

_MARK_HIDDEN = r"""
() => {
  const vw = window.innerWidth, vh = window.innerHeight;
  let marked = 0;
  const hidden = (el) => {
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return true;
    if (parseFloat(cs.opacity) === 0) return true;
    const r = el.getBoundingClientRect();
    if (cs.display !== 'contents' && r.width === 0 && r.height === 0) return true;
    if (r.right < 0 || r.bottom < -vh || r.left > vw * 4) return true;
    return false;
  };
  const walk = (el) => {
    for (const c of el.children) {
      if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'svg'].includes(c.tagName)) continue;
      if (c.textContent.trim() && hidden(c)) {
        c.setAttribute('style', (c.getAttribute('style') || '') + ';display:none');
        c.setAttribute('data-goggles-rendered-hidden', '1');
        marked++;
      } else {
        walk(c);
      }
    }
  };
  if (document.body) walk(document.body);
  // Scripts have already run; their source is not page content and should not reach the agent.
  document.querySelectorAll('script').forEach((s) => s.remove());
  return marked;
}
"""


def render_html(url: str, timeout_ms: int = 15000, wait_ms: int = 500) -> str:
    """Load `url` in headless Chromium and return its rendered HTML with invisible elements marked."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover - depends on the extra
        raise ImportError('Render mode needs Playwright: pip install "goggles-ai[render]" && '
                          "playwright install chromium") from exc

    with sync_playwright() as p:
        browser = None
        for kwargs in ({}, {"channel": "msedge"}, {"channel": "chrome"}):
            try:
                browser = p.chromium.launch(**kwargs)
                break
            except Exception:
                continue
        if browser is None:
            raise RuntimeError("No browser for render mode. Run: playwright install chromium")
        try:
            page = browser.new_page(java_script_enabled=True)
            page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 5000))
            except Exception:
                pass
            page.wait_for_timeout(wait_ms)
            page.evaluate(_MARK_HIDDEN)
            return page.content()
        finally:
            browser.close()
