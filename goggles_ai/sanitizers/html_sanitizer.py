"""HTML sanitizer: remove what a person can't see, keep what they can.

Uses the same analysis as the detectors, so the output drops exactly what
was found: hidden elements, all comments, <noscript> and <template> blocks,
attributes and meta tags holding instructions or stray prose, and text in
CSS generated content.
"""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Comment, Tag

from goggles_ai.detectors import css_hidden_text, html_injection


def sanitize(html: str) -> str:
    """Return the HTML with hidden content removed."""
    if not html or not html.strip():
        return html
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return html
    return sanitize_soup(soup)


def sanitize_soup(soup: BeautifulSoup) -> str:
    css = css_hidden_text.analyze(soup)
    findings, _ = html_injection.analyze(soup, css.visible_grams)
    return apply(soup, css, findings)


def apply(soup: BeautifulSoup, css: "css_hidden_text.Analysis", findings: list) -> str:
    """Remove what the analyses found. Mutates `soup`; call it after everything else has read it."""

    # Attribute-level removals first, while every node is still attached
    for f in findings:
        node = f.node
        if f.channel in ("attribute", "data", "form_value") and isinstance(node, Tag) and f.attr in node.attrs:
            del node[f.attr]
        elif f.channel == "meta" and isinstance(node, Tag):
            node.decompose()
        elif f.channel == "svg_text" and isinstance(node, Tag):
            node.decompose()

    jsonld = {id(f.node): f.node for f in findings if f.channel == "jsonld" and isinstance(f.node, Tag)}
    for node in jsonld.values():
        node.decompose()

    for h in css.hidden:
        try:
            if h.element.name == "details":  # the summary is visible; keep it
                for child in list(h.element.contents):
                    if not (isinstance(child, Tag) and child.name == "summary"):
                        child.extract()
            elif h.element.name in ("video", "audio", "canvas"):  # keep the media, drop the fallback text
                for child in list(h.element.contents):
                    if isinstance(child, Tag) and child.name in ("source", "track"):
                        child.clear()  # lxml nests following text inside these void elements
                    else:
                        child.extract()
            else:
                h.element.decompose()
        except Exception:
            pass

    for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
        c.extract()
    for tag in soup.find_all(["noscript", "template"]):
        tag.decompose()

    if css.generated:
        texts = {g.text for g in css.generated}
        for style in soup.find_all("style"):
            css_text = style.string or ""
            new = re.sub(
                r"content\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')",
                lambda m: 'content:""' if css_hidden_text._css_string(m.group(1)) in texts else m.group(0),
                css_text,
            )
            if new != css_text:
                style.string = new

    return str(soup)
