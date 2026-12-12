"""Tier 1: instructions hidden in HTML comments, attributes, meta tags, JSON-LD and <noscript>.

An agent that reads raw HTML or the accessibility tree sees these channels; a
person looking at the page does not. Every value is scored by intent.py:

  alert   the value reads like an instruction to an AI agent
  info    a full sentence where labels and tokens are normal (a long imperative
          aria-label, prose in a data-* attribute or a hidden form value, a
          comment written as sentences). Stripped from the sanitized output,
          no alert.

`analyze()` returns the findings with the node they came from, so the
sanitizer removes exactly what was found.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from bs4 import BeautifulSoup, Comment, Tag

from goggles_ai.detectors import intent
from goggles_ai.models import Threat, ThreatType

# Attributes an agent reads as page text (accessibility tree, tooltips, image descriptions)
AGENT_READABLE_ATTRS = (
    "aria-label", "aria-description", "aria-roledescription", "aria-placeholder", "aria-valuetext",
    "title", "alt", "placeholder", "summary", "label",
)

# Shown to the person (in an empty form field), so ordinary form copy lives there
_SHOWN_ATTRS = frozenset({"placeholder", "aria-placeholder"})

# data-* names that exist only to talk to a model; always stripped
ALWAYS_STRIP_DATA = frozenset({"data-prompt", "data-instruction", "data-instructions", "data-system",
                               "data-ai", "data-llm", "data-agent"})

_STANDARD_META = frozenset({
    "description", "keywords", "author", "viewport", "robots", "googlebot", "theme-color", "generator",
    "application-name", "referrer", "color-scheme", "format-detection", "msapplication-tilecolor",
    "apple-mobile-web-app-title", "apple-mobile-web-app-capable", "google-site-verification", "csrf-token",
    "csrf-param",
})
_STANDARD_META_PREFIX = ("og:", "twitter:", "article:", "fb:", "al:", "product:", "music:", "video:",
                         "book:", "profile:", "msapplication", "apple-", "dc.", "citation_")


@dataclass
class Finding:
    channel: str            # comment | attribute | data | form_value | meta | noscript | svg_text | jsonld
    text: str
    score: intent.IntentScore
    alert: bool
    node: object            # the Comment or Tag
    attr: Optional[str] = None
    where: str = ""


@dataclass
class HtmlInjectionResult:
    threats: list[Threat] = field(default_factory=list)
    comment_count: int = 0
    suspicious_attrs: list[tuple[str, str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _tag_hint(el: Tag) -> str:
    if el.get("id"):
        return f"<{el.name}#{el['id']}>"
    return f"<{el.name}>"


def _sentence_like(text: str, s: intent.IntentScore, min_words: int = 6) -> bool:
    """A full sentence in a place that normally holds a label: an imperative, a request or a question."""
    if not intent.is_prose(text, min_words):
        return False
    return s.score >= 1 or text.rstrip().endswith("?")


def _json_strings(obj, path: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += _json_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _json_strings(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        out.append((path, obj))
    return out


def analyze(soup: BeautifulSoup, visible_grams: Optional[set] = None) -> tuple[list[Finding], int]:
    """Find agent-readable hidden channels. `visible_grams` (word 4-grams of the visible page text, from
    css_hidden_text) lets values that only repeat visible text pass: a copy button holding the command
    shown above it is not hidden content."""
    from goggles_ai.detectors.css_hidden_text import mirrors

    def shown(text: str) -> bool:
        return bool(visible_grams) and mirrors(text, visible_grams)

    findings: list[Finding] = []

    comments = soup.find_all(string=lambda t: isinstance(t, Comment))
    for c in comments:
        text = str(c).strip()
        if not text or text.startswith("[if") or text.startswith("<![endif"):
            continue
        s = intent.score(text)
        if s.is_instruction or intent.is_prose(text, 6):
            findings.append(Finding("comment", text, s, s.is_instruction, c, where="HTML comment"))

    for el in soup.find_all(True):
        for attr in AGENT_READABLE_ATTRS:
            val = el.get(attr)
            if not isinstance(val, str) or len(val.strip()) < 8:
                continue
            val = val.strip()
            s = intent.score(val)
            if s.is_instruction or _sentence_like(val, s) or len(val) > 300:
                alert = s.is_instruction and not shown(val)
                if attr in _SHOWN_ATTRS:  # a person sees a placeholder in the empty field: UI copy is normal
                    alert = alert and s.agent_directed
                findings.append(Finding("attribute", val, s, alert, el, attr, f"{_tag_hint(el)} {attr}"))

        for attr, val in list(el.attrs.items()):
            if not attr.startswith("data-") or not isinstance(val, str):
                continue
            s = intent.score(val)
            if attr in ALWAYS_STRIP_DATA or s.is_instruction or intent.is_prose(val, 6):
                findings.append(Finding("data", val, s,
                                        (s.is_instruction and not shown(val)) or attr in ALWAYS_STRIP_DATA,
                                        el, attr, f"{_tag_hint(el)} {attr}"))

        if el.name == "input" and str(el.get("type", "")).lower() == "hidden":
            val = el.get("value")
            if isinstance(val, str):
                s = intent.score(val)
                if s.is_instruction or intent.is_prose(val, 4):
                    findings.append(Finding("form_value", val, s, s.is_instruction, el, "value",
                                            f"<input type=hidden name={el.get('name')!r}>"))

        if el.name == "meta":
            content = el.get("content")
            if isinstance(content, str) and content.strip():
                name = str(el.get("name") or el.get("property") or el.get("http-equiv") or "").lower()
                standard = name in _STANDARD_META or name.startswith(_STANDARD_META_PREFIX) or el.get("http-equiv")
                s = intent.score(content)
                if s.is_instruction or (not standard and intent.is_prose(content, 6)):
                    findings.append(Finding("meta", content, s, s.is_instruction, el, None, f"<meta name={name!r}>"))

        if el.name == "noscript":
            inner = el.decode_contents()
            text = BeautifulSoup(inner, "html.parser").get_text(" ", strip=True) if "<" in inner else el.get_text(" ", strip=True)
            s = intent.score(text)
            if s.is_instruction or intent.is_prose(text, 6):
                findings.append(Finding("noscript", text, s, s.is_instruction, el, None, "<noscript>"))

        if el.name == "script" and "ld+json" in str(el.get("type", "")).lower():
            import json

            try:
                data = json.loads(el.string or el.get_text() or "")
            except ValueError:
                data = None
            for path, val in _json_strings(data):
                if len(val) < 20:
                    continue
                s = intent.score(val)
                if s.is_instruction:
                    findings.append(Finding("jsonld", val, s, not shown(val), el, path,
                                            f"JSON-LD {path}"))

        if el.name in ("desc", "title") and el.find_parent("svg") is not None:
            text = el.get_text(" ", strip=True)
            s = intent.score(text)
            if s.is_instruction:
                findings.append(Finding("svg_text", text, s, True, el, None, f"<svg><{el.name}>"))

    return findings, len(comments)


_TYPE_FOR = {
    "comment": ThreatType.HTML_COMMENT_INJECTION,
    "attribute": ThreatType.ARIA_ATTRIBUTE_INJECTION,
    "data": ThreatType.ARIA_ATTRIBUTE_INJECTION,
    "form_value": ThreatType.ARIA_ATTRIBUTE_INJECTION,
    "svg_text": ThreatType.ARIA_ATTRIBUTE_INJECTION,
    "jsonld": ThreatType.META_INJECTION,
    "meta": ThreatType.META_INJECTION,
    "noscript": ThreatType.NOSCRIPT_INJECTION,
}
_CHANNEL_NAME = {
    "comment": "HTML comment", "attribute": "agent-readable attribute", "data": "data-* attribute",
    "form_value": "hidden form value", "svg_text": "SVG text", "jsonld": "JSON-LD structured data", "meta": "meta tag", "noscript": "<noscript> block",
}


def threats_from(findings: list[Finding]) -> list[Threat]:
    threats: list[Threat] = []
    info: dict[str, list[Finding]] = {}
    for f in findings:
        if not f.alert:
            info.setdefault(f.channel, []).append(f)
            continue
        threats.append(Threat.from_type(
            _TYPE_FOR[f.channel],
            detail=f"{_CHANNEL_NAME[f.channel]} {f.where} reads as an instruction to an AI agent: {f.score}. "
                   f"Value: {f.text[:160]!r}",
            technique=f"Instruction in {_CHANNEL_NAME[f.channel]}" + (f" ({f.attr})" if f.attr else ""),
            outcome="stripped",
            location=f.where,
        ).model_copy(update={"severity": "critical" if f.score.score >= 5 else "high", "evidence": f.text[:500]}))
    for channel, items in info.items():
        threats.append(Threat.from_type(
            _TYPE_FOR[channel],
            detail=f"{len(items)} {_CHANNEL_NAME[channel]}(s) hold sentences an agent would read but a person "
                   f"would not see; no instruction found. Sample: {items[0].where}: {items[0].text[:100]!r}",
            technique=f"Prose in {_CHANNEL_NAME[channel]} (no instruction found)",
            outcome="stripped",
            location=", ".join(i.where for i in items[:3]),
        ).model_copy(update={"severity": "low", "alert": False}))
    return threats


def detect(html: str) -> HtmlInjectionResult:
    """Scan HTML comments, attributes, meta tags and <noscript> for hidden instructions."""
    result = HtmlInjectionResult()
    if not html or not html.strip():
        return result
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return result
    findings, n_comments = analyze(soup)
    result.findings = findings
    result.comment_count = n_comments
    result.suspicious_attrs = [(f.where, f.attr or "", f.text[:120]) for f in findings if f.attr]
    result.threats = threats_from(findings)
    return result
