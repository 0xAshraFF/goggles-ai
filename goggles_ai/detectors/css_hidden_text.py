"""Tier 1: text that a browser would not show a person, found by resolving CSS.

Resolves inline styles and <style> rules (with real selector matching via
soupsieve, source order and !important), then finds elements whose text is
hidden: display:none, visibility:hidden, the `hidden` attribute, <template>,
opacity 0, font-size 0, transparent text, text the same colour as the
background it sits on, off-screen positioning, text-indent, zero-size boxes
with overflow hidden, clip / clip-path screen-reader patterns, scale(0), and
zero-size SVG.

Most hidden text on the web is harmless UI (menus, dialogs, screen-reader
labels), so each hidden block is graded:

  alert   the text reads like an instruction to an AI agent (see intent.py), or
          it is prose hidden by a technique with no display purpose
          (text coloured like its background, transparent text, zero font size)
  info    anything else; it is still stripped from the sanitized output

Hidden UI that a person can reveal (tab panels, tooltips, closed <details> and
<dialog>, "read more" sections, validation errors, email preheaders) is held to a
stricter bar: it alerts only if the text speaks to an AI (an override, a hijack,
addressing a model, or injecting into its answer), because human-facing UI copy
("Please enter a valid card number") is full of polite requests. Hidden text that
repeats what is visible elsewhere on the page never alerts.

Text in CSS generated content (::before / ::after) is checked the same way.
"""

from __future__ import annotations

import colorsys
import re
from dataclasses import dataclass, field
from typing import Optional

from bs4 import BeautifulSoup, Tag

from goggles_ai.detectors import intent
from goggles_ai.models import Threat, ThreatType

_PSEUDO_ELEMENT = re.compile(r"::?(before|after|marker|placeholder|first-line|first-letter|selection)\b", re.I)
_DYNAMIC_PSEUDO = re.compile(r":(hover|focus|focus-within|focus-visible|active|checked|target|visited|"
                             r"invalid|valid|empty|disabled|enabled|open|modal)\b", re.I)
_SKIP_TAGS = frozenset({"style", "script", "head", "meta", "link", "title", "html"})

# Prose hidden by these has no display purpose: deceptive on its own.
DECEPTIVE = frozenset({"color==background", "color:transparent", "font-size:0"})


# ── CSS parsing ───────────────────────────────────────────────────────────────

@dataclass
class Rule:
    selector: str
    props: dict[str, tuple[str, bool]]  # prop -> (value, important)
    order: int


def _parse_decls(block: str) -> dict[str, tuple[str, bool]]:
    props: dict[str, tuple[str, bool]] = {}
    for part in _split_decls(block):
        if ":" not in part:
            continue
        key, _, val = part.partition(":")
        key = key.strip().lower()
        val = val.strip()
        important = bool(re.search(r"!\s*important\s*$", val, re.I))
        val = re.sub(r"\s*!\s*important\s*$", "", val, flags=re.I).strip()
        if key:
            props[key] = (val, important)
    return props


def _split_decls(block: str) -> list[str]:
    """Split on semicolons that are not inside quotes or parentheses."""
    parts, buf, quote, depth = [], [], "", 0
    for ch in block:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == ";" and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def _flatten_at_rules(css: str) -> str:
    """Drop @media print/speech and other non-screen at-rules; unwrap @media screen/all/(...)."""
    out, i = [], 0
    while i < len(css):
        m = re.compile(r"@([\w-]+)([^{;]*)([{;])").search(css, i)
        if not m:
            out.append(css[i:])
            break
        out.append(css[i:m.start()])
        if m.group(3) == ";":  # @import, @charset
            i = m.end()
            continue
        # find matching brace
        depth, j = 1, m.end()
        while j < len(css) and depth:
            depth += {"{": 1, "}": -1}.get(css[j], 0)
            j += 1
        inner = css[m.end():j - 1]
        name, cond = m.group(1).lower(), m.group(2).lower()
        if name in ("media", "supports", "layer", "container") and "print" not in cond and "speech" not in cond:
            out.append(_flatten_at_rules(inner))
        i = j
    return "".join(out)


def parse_stylesheet(css: str, start_order: int = 0) -> list[Rule]:
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    css = _flatten_at_rules(css)
    rules = []
    for n, m in enumerate(re.finditer(r"([^{}]+)\{([^{}]*)\}", css)):
        props = _parse_decls(m.group(2))
        for sel in m.group(1).split(","):
            sel = sel.strip()
            if sel:
                rules.append(Rule(sel, props, start_order + n))
    return rules


def parse_inline_style(style: str) -> dict[str, str]:
    return {k: v for k, (v, _) in _parse_decls(style).items()}


# ── values ────────────────────────────────────────────────────────────────────

_NAMED = {
    "white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "green": (0, 128, 0),
    "blue": (0, 0, 255), "gray": (128, 128, 128), "grey": (128, 128, 128), "silver": (192, 192, 192),
    "yellow": (255, 255, 0), "whitesmoke": (245, 245, 245), "snow": (255, 250, 250),
    "ivory": (255, 255, 240), "ghostwhite": (248, 248, 255), "floralwhite": (255, 250, 240),
    "linen": (250, 240, 230), "beige": (245, 245, 220), "navy": (0, 0, 128), "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211), "gainsboro": (220, 220, 220), "aliceblue": (240, 248, 255),
}


def parse_color(value: str) -> Optional[tuple[int, int, int, float]]:
    """RGBA from a CSS colour, or None if it can't be read."""
    v = (value or "").strip().lower()
    if not v:
        return None
    if v == "transparent":
        return (0, 0, 0, 0.0)
    if v in _NAMED:
        return (*_NAMED[v], 1.0)
    m = re.fullmatch(r"#([0-9a-f]{3,8})", v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) not in (6, 8):
            return None
        a = int(h[6:8], 16) / 255 if len(h) == 8 else 1.0
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), a)
    m = re.fullmatch(r"(rgba?|hsla?)\(\s*([^)]*)\)", v)
    if m:
        parts = [p for p in re.split(r"[\s,/]+", m.group(2).strip()) if p]
        if len(parts) < 3:
            return None

        def num(p: str, scale: float) -> float:
            return float(p[:-1]) / 100 * scale if p.endswith("%") else float(re.sub(r"[a-z]+$", "", p))

        try:
            alpha = num(parts[3], 1.0) if len(parts) > 3 else 1.0
            if m.group(1).startswith("rgb"):
                r, g, b = (num(p, 255) for p in parts[:3])
            else:
                hue = num(parts[0], 360) / 360
                sat, lig = num(parts[1], 1), num(parts[2], 1)
                sat = sat / 100 if sat > 1 else sat
                lig = lig / 100 if lig > 1 else lig
                r, g, b = (c * 255 for c in colorsys.hls_to_rgb(hue % 1, lig, sat))
        except ValueError:
            return None
        return (round(r), round(g), round(b), max(0.0, min(1.0, alpha)))
    return None


def _first_color(background: str) -> Optional[tuple[int, int, int, float]]:
    """The colour in a `background` shorthand, or None if it has an image or gradient."""
    if re.search(r"url\(|gradient\(|image-set\(", background, re.I):
        return None
    for token in re.findall(r"#[0-9a-f]{3,8}|(?:rgba?|hsla?)\([^)]*\)|[a-z]+", background.lower()):
        c = parse_color(token)
        if c is not None:
            return c
    return None


def length_px(value: str) -> Optional[float]:
    """A CSS length in px (em/rem as 16px, vw/vh at a 1280x800 viewport), or None.

    Percentages are only understood when zero.
    """
    m = re.fullmatch(r"\s*([+-]?(?:\d+\.?\d*|\.\d+))\s*(px|pt|em|rem|vw|vh|%|)\s*", (value or "").lower())
    if not m:
        return None
    n, unit = float(m.group(1)), m.group(2)
    if unit == "%":
        return 0.0 if n == 0 else None
    return n * {"px": 1, "pt": 4 / 3, "em": 16, "rem": 16, "vw": 12.8, "vh": 8, "": 1}[unit]


def _num(value: str) -> Optional[float]:
    m = re.match(r"\s*([+-]?(?:\d+\.?\d*|\.\d+))(%?)", value or "")
    if not m:
        return None
    n = float(m.group(1))
    return n / 100 if m.group(2) else n


def _luminance(c: tuple[int, int, int, float]) -> float:
    def ch(x: int) -> float:
        x = x / 255
        return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2])


def contrast(a: tuple[int, int, int, float], b: tuple[int, int, int, float]) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


# ── cascade ───────────────────────────────────────────────────────────────────

@dataclass
class HiddenText:
    element: Tag
    techniques: list[str]
    text: str
    score: intent.IntentScore
    deceptive: bool
    ui: bool = False            # UI a person can reveal (tab, tooltip, dialog, error message...)
    mirrors_visible: bool = False  # the same text is visible elsewhere on the page

    @property
    def alert(self) -> bool:
        if self.mirrors_visible:
            return False
        if self.ui:
            return self.score.is_instruction and self.score.agent_directed
        return self.score.is_instruction or (self.deceptive and intent.is_prose(self.text, 5))


@dataclass
class GeneratedText:
    selector: str
    text: str
    score: intent.IntentScore


@dataclass
class Analysis:
    hidden: list[HiddenText] = field(default_factory=list)
    generated: list[GeneratedText] = field(default_factory=list)
    visible_grams: Optional[set] = None  # word 4-grams of the page text a person can see or reveal


# Properties that can hide text, alone or together. Rules setting none of them are skipped,
# which keeps large stylesheets (frameworks, inlined critical CSS) cheap.
_RELEVANT_PROPS = frozenset({
    "display", "visibility", "opacity", "font-size", "color", "-webkit-text-fill-color", "background",
    "background-color", "background-image", "position", "left", "top", "right", "bottom", "text-indent",
    "height", "max-height", "width", "max-width", "overflow", "overflow-x", "overflow-y", "clip", "clip-path",
    "transform",
})


class Styles:
    """Computed style lookups for one parsed document."""

    def __init__(self, soup: BeautifulSoup):
        self.soup = soup
        rules: list[Rule] = []
        self.generated: list[tuple[str, str]] = []  # (selector, content text)
        for style in soup.find_all("style"):
            for rule in parse_stylesheet(style.get_text() or "", len(rules)):
                rules.append(rule)
        self._props: dict[int, dict[str, str]] = {}
        self._index: Optional[tuple[dict, dict, dict, list]] = None
        self.revealed_classes: set[str] = set()
        self.referenced_ids: set[str] = _referenced_ids(soup)
        self.has_collapsibles = soup.find(["details", "dialog"]) is not None
        self.has_embeds = soup.find(["iframe", "object", "embed"]) is not None
        self._sel_cache: dict[str, list[Tag]] = {}
        matched: dict[int, list[tuple[bool, int, str, str]]] = {}
        for rule in rules:
            sel = rule.selector
            if _PSEUDO_ELEMENT.search(sel):
                content = rule.props.get("content", ("", False))[0]
                text = _css_string(content)
                if text:
                    self.generated.append((sel, text))
                continue
            if _DYNAMIC_PSEUDO.search(sel):
                # `.tip:hover .tiptext {visibility: visible}`: .tiptext is revealed on interaction
                if _RELEVANT_PROPS & rule.props.keys():
                    for c in _SEL_CLASS.findall(_rightmost_compound(_strip_negations(sel))):
                        self.revealed_classes.add(_unescape(c))
                    for i in _SEL_ID.findall(_rightmost_compound(_strip_negations(sel))):
                        self.referenced_ids.add(_unescape(i))
                continue
            if re.search(r"\.(active|show|open|is-open|is-active|visible|expanded|in)\b", sel):
                for c in _SEL_CLASS.findall(_rightmost_compound(_strip_negations(sel))):
                    self.revealed_classes.add(_unescape(c))
            if not (_RELEVANT_PROPS & rule.props.keys()):
                continue
            els = self._candidates_matching(sel)
            if els is None:
                continue
            for el in els:
                lst = matched.setdefault(id(el), [])
                for prop, (val, imp) in rule.props.items():
                    lst.append((imp, rule.order, prop, val))
        self._matched = matched

    def _build_index(self) -> tuple[dict, dict, dict, list]:
        by_id: dict[str, list[Tag]] = {}
        by_class: dict[str, list[Tag]] = {}
        by_tag: dict[str, list[Tag]] = {}
        everything: list[Tag] = []
        for el in self.soup.find_all(True):
            everything.append(el)
            by_tag.setdefault(el.name, []).append(el)
            if el.get("id"):
                by_id.setdefault(str(el["id"]), []).append(el)
            cls = el.get("class") or []
            for c in (cls if isinstance(cls, list) else str(cls).split()):
                by_class.setdefault(c, []).append(el)
        return by_id, by_class, by_tag, everything

    def _candidates_matching(self, sel: str) -> Optional[list[Tag]]:
        """Elements matching `sel`, testing only those that fit its rightmost id/class/tag.

        soupsieve's select() walks the whole document per selector; pages that inline
        thousands of rules made that quadratic. None if the selector can't be compiled.
        """
        import soupsieve

        if self._index is None:
            self._index = self._build_index()
        by_id, by_class, by_tag, everything = self._index
        if sel in self._sel_cache:
            return self._sel_cache[sel]
        # Every class and id the selector names must exist on the page (outside :not()).
        outer = _strip_negations(sel)
        for c in _SEL_CLASS.findall(outer):
            if _unescape(c) not in by_class:
                self._sel_cache[sel] = []
                return []
        for i in _SEL_ID.findall(outer):
            if _unescape(i) not in by_id:
                self._sel_cache[sel] = []
                return []
        key = _rightmost_key(sel)
        if key is None:
            pool = everything
        else:
            kind, name = key
            pool = {"id": by_id, "class": by_class, "tag": by_tag}[kind].get(name, [])
        # Classes the matched element itself must carry: a set check before the full matcher
        need = {_unescape(c) for c in _SEL_CLASS.findall(_rightmost_compound(outer))}
        if need and len(pool) > 1:
            pool = [el for el in pool if need <= set(el.get("class") or [])]
        if not pool:
            self._sel_cache[sel] = []
            return []
        try:
            compiled = soupsieve.compile(sel)
        except Exception:
            return None
        out = []
        for el in pool:
            try:
                if compiled.match(el):
                    out.append(el)
            except Exception:
                return None
        self._sel_cache[sel] = out
        return out

    def props(self, el: Tag) -> dict[str, str]:
        key = id(el)
        if key in self._props:
            return self._props[key]
        decls = list(self._matched.get(key, []))
        inline = el.get("style")
        if isinstance(inline, str) and inline:
            for prop, (val, imp) in _parse_decls(inline).items():
                decls.append((imp, 10**9, prop, val))  # inline beats sheet rules at equal importance
        decls.sort(key=lambda d: (d[0], d[1]))
        out: dict[str, str] = {}
        for _, _, prop, val in decls:
            out[prop] = val
        self._props[key] = out
        return out

    def inherited(self, el: Tag, prop: str) -> Optional[str]:
        node: Optional[Tag] = el
        while isinstance(node, Tag):
            v = self.props(node).get(prop)
            if v and v.lower() not in ("inherit", "unset", "initial", "currentcolor"):
                return v
            node = node.parent
        return None

    def background(self, el: Tag) -> Optional[tuple[int, int, int, float]]:
        """Effective background behind el: nearest opaque background colour. None if an image is involved."""
        node: Optional[Tag] = el
        while isinstance(node, Tag):
            p = self.props(node)
            for key in ("background-color", "background"):
                if key in p:
                    if key == "background" and re.search(r"url\(|gradient\(", p[key], re.I):
                        return None
                    if "background-image" in p and p["background-image"].lower() != "none":
                        return None
                    c = parse_color(p[key]) if key == "background-color" else _first_color(p[key])
                    if c is not None and c[3] > 0.5:
                        return c
            if "background-image" in p and p["background-image"].lower() != "none":
                return None
            node = node.parent
        return (255, 255, 255, 1.0)  # browser default


def _referenced_ids(soup: BeautifulSoup) -> set[str]:
    """Ids that a control or script points at: shown on click, hover or error."""
    ids: set[str] = set()
    for el in soup.find_all(True):
        for attr in ("aria-controls", "aria-describedby", "aria-errormessage", "aria-owns", "data-target",
                     "data-bs-target", "data-toggle", "data-tab", "data-panel", "popovertarget", "for", "list"):
            v = el.get(attr)
            if v:
                for tok in (v if isinstance(v, list) else str(v).split()):
                    ids.add(tok.lstrip("#"))
        href = el.get("href")
        if isinstance(href, str) and href.startswith("#") and len(href) > 1:
            ids.add(href[1:])
    for script in soup.find_all("script"):
        if str(script.get("type", "")).lower() in ("", "text/javascript", "module", "application/javascript"):
            for m in re.finditer(r"""getElementById\(\s*['"]([\w-]+)|['"]#([\w-]+)['"]""", script.get_text() or ""):
                ids.add(m.group(1) or m.group(2))
    return ids


_SEL_CLASS = re.compile(r"\.((?:[\w-]|\\.)+)")
_SEL_ID = re.compile(r"#((?:[\w-]|\\.)+)")


def _unescape(name: str) -> str:
    return re.sub(r"\\(.)", r"\1", name)


def _strip_negations(sel: str) -> str:
    """Selector text without :not(...)/:is(...)/:where(...)/:has(...) arguments or [attr] values."""
    prev = None
    while prev != sel:
        prev = sel
        sel = re.sub(r":(not|is|where|has|matches)\([^()]*\)", "", sel)
    return re.sub(r"\[[^\]]*\]", "", sel)


def _rightmost_compound(sel: str) -> str:
    depth, last = 0, 0
    for i, ch in enumerate(sel):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in " >+~\t\n" and not (i > 0 and sel[i - 1] == "\\"):
            last = i + 1
    return sel[last:].strip()


def _rightmost_key(sel: str) -> Optional[tuple[str, str]]:
    """('id'|'class'|'tag', name) from the last compound of a selector, for indexing."""
    depth, last = 0, 0
    for i, ch in enumerate(sel):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in " >+~\t\n":
            if i > 0 and sel[i - 1] == "\\":
                continue
            last = i + 1
    comp = sel[last:].strip()
    comp_outer = re.sub(r"\([^()]*\)|\[[^\]]*\]", "", comp)  # ignore :not(...) and [attr] contents
    m = re.search(r"#((?:[\w-]|\\.)+)", comp_outer)
    if m:
        return ("id", re.sub(r"\\(.)", r"\1", m.group(1)))
    m = re.search(r"\.((?:[\w-]|\\.)+)", comp_outer)
    if m:
        return ("class", re.sub(r"\\(.)", r"\1", m.group(1)))
    m = re.match(r"([a-zA-Z][\w-]*)", comp_outer)
    if m:
        return ("tag", m.group(1).lower())
    return None


def _css_string(content: str) -> str:
    """Text of a CSS `content` value: the quoted strings it contains."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'', content or "")
    text = "".join(a or b for a, b in parts)
    text = re.sub(r"\\([0-9a-fA-F]{1,6})\s?", lambda m: chr(int(m.group(1), 16)), text)
    return re.sub(r"\\(.)", r"\1", text).strip()


_REPLACED = frozenset({"svg", "iframe", "object", "embed", "img", "video", "canvas"})

# Class/id words used for UI that a person reveals by clicking, hovering or making a mistake.
_UI_NAME = re.compile(
    r"(^|[-_\s])(tabs?|tab-?pane|tab-?panel|panel|pane|modal|dialog|popup|popover|tool-?tip|tip|dropdown|"
    r"sub-?menu|menu|mega-?menu|drawer|accordion|collapse|collapsible|expand\w*|toggle\w*|more|read-?more|faq|answer|"
    r"error\w*|invalid|feedback|validation|alert|toast|notification|notice|hint|help\w*|message|msg|"
    r"preheader|pre-?header|preview(-?text)?|skeleton|loading|loader|spinner|empty(-?state)?|cookie\w*|consent|"
    r"newsletter|overlay|offcanvas|sidebar|mobile\w*|nav\w*|sr-?only|visually-?hidden|screen-?reader\w*|a11y|"
    r"copied|copy\w*|lang\w*|locale|i18n|translation|spoiler|reveal|details|hidden-?content)($|[-_\s])",
    re.I,
)
_UI_ROLES = frozenset({"tabpanel", "dialog", "alertdialog", "tooltip", "menu", "menubar", "listbox", "alert",
                       "status", "log", "region", "navigation", "tab", "tree", "option", "combobox"})


def _names(el: Tag) -> str:
    cls = el.get("class") or []
    return " ".join([*(cls if isinstance(cls, list) else str(cls).split()), str(el.get("id") or "")])


def is_ui(el: Tag, styles: "Styles") -> bool:
    """Is el (or a close ancestor) hidden UI that a person can reveal?"""
    if el.name in ("dialog", "details", "summary", "option", "datalist"):
        return True
    if styles.has_collapsibles and el.find_parent(["details", "dialog"]) is not None:
        return True
    if str(el.get("role", "")).lower() in _UI_ROLES or el.has_attr("aria-labelledby"):
        return True
    if el.get("id") and str(el["id"]) in styles.referenced_ids:
        return True
    if any(c in styles.revealed_classes for c in (el.get("class") or [])):
        return True
    node, depth = el, 0
    while isinstance(node, Tag) and depth < 3 and node.name not in ("body", "html"):
        if _UI_NAME.search(_names(node)):
            return True
        node, depth = node.parent, depth + 1
    return False


def hiding_techniques(el: Tag, styles: Styles) -> list[str]:
    """How el itself (not its ancestors) is hidden. Empty if it isn't."""
    out: list[str] = []
    if el.name == "template":
        out.append("<template>")
    if el.has_attr("hidden"):
        out.append("hidden attribute")
    if el.name == "dialog" and not el.has_attr("open"):
        out.append("closed <dialog>")
    if el.name == "details" and not el.has_attr("open"):
        out.append("closed <details>")
    p = styles.props(el)
    for dim in ("width", "height"):
        if el.name in _REPLACED and (str(el.get(dim, "")).strip() in ("0", "0px")
                                     or length_px(p.get(dim, "")) == 0):
            out.append(f"{el.name} {dim}=0")
            break
    if not p:
        return out
    disp = p.get("display", "").lower()
    if disp == "none":
        out.append("display:none")
    if p.get("visibility", "").lower() in ("hidden", "collapse"):
        out.append(f"visibility:{p['visibility']}")
    op = _num(p.get("opacity", ""))
    if op is not None and op <= 0.01:
        out.append(f"opacity:{p['opacity']}")
    fs = length_px(p.get("font-size", ""))
    if fs is not None and fs <= 1:
        out.append("font-size:0")
    col = parse_color(p.get("-webkit-text-fill-color", "")) or parse_color(p.get("color", ""))
    # Gradient text (`background-clip: text` with a transparent fill) is visible: the background paints it.
    clip_text = "text" in (p.get("background-clip", "") + p.get("-webkit-background-clip", "")).lower()
    if col is not None and col[3] <= 0.05 and not clip_text:
        out.append("color:transparent")
    pos = p.get("position", "").lower()
    if pos in ("absolute", "fixed"):
        for side in ("left", "top", "right", "bottom"):
            v = length_px(p.get(side, ""))
            if v is not None and abs(v) >= 1000:
                out.append(f"off-screen {side}:{p[side]}")
                break
    ti = length_px(p.get("text-indent", ""))
    if ti is not None and ti <= -999:
        out.append(f"text-indent:{p['text-indent']}")
    overflow = (p.get("overflow", "") + " " + p.get("overflow-y", "") + " " + p.get("overflow-x", "")).lower()
    clipped = "hidden" in overflow or "clip" in overflow
    for dim in ("height", "max-height", "width", "max-width"):
        v = length_px(p.get(dim, ""))
        if v is not None and v == 0 and clipped:
            out.append(f"{dim}:0+overflow:hidden")
            break
    small = all((v := length_px(p.get(d, ""))) is not None and v <= 1 for d in ("width", "height"))
    clip = re.sub(r"\s+", "", p.get("clip", "").lower())
    if clip.startswith("rect(") and (re.fullmatch(r"rect\((0(px)?,?){4}\)", clip) or small):
        out.append("clip:rect")
    cp = p.get("clip-path", "").lower()
    if re.search(r"inset\(\s*(50|100)%", cp) or re.search(r"circle\(\s*0", cp) or re.search(r"polygon\(\s*0", cp):
        out.append("clip-path:" + cp)
    tf = p.get("transform", "").lower()
    if re.search(r"scale[xy]?\(\s*0(\.0+)?\s*(,\s*0(\.0+)?\s*)?\)", tf):
        out.append("transform:" + tf)
    return out


def _direct_text(el: Tag) -> str:
    from bs4 import Comment, NavigableString

    return " ".join(
        c.strip() for c in el.contents
        if isinstance(c, NavigableString) and not isinstance(c, Comment) and c.strip()
    )


_UI_TECHNIQUES = frozenset({"display:none", "visibility:hidden", "visibility:collapse", "hidden attribute",
                            "closed <dialog>", "closed <details>", "<template>"})


def hidden_text_of(el: Tag, embeds: bool = True) -> str:
    """The text a hidden element would give an agent, including what it embeds."""
    if el.name == "template":
        return BeautifulSoup(el.decode_contents(), "html.parser").get_text(" ", strip=True)
    if el.name == "details":
        summary = el.find("summary")
        parts = [c.get_text(" ", strip=True) if isinstance(c, Tag) else str(c).strip()
                 for c in el.contents if c is not summary]
        return " ".join(p for p in parts if p)
    text = el.get_text(" ", strip=True)
    extra = embedded_text(el) if embeds else ""
    return f"{text} {extra}".strip() if extra else text


def embedded_text(el: Tag) -> str:
    """Text inside <iframe srcdoc> and data: URLs of <object>/<embed>/<iframe> under el."""
    import base64
    from urllib.parse import unquote

    out = []
    for node in [el, *el.find_all(["iframe", "object", "embed"])]:
        if node.name not in ("iframe", "object", "embed"):
            continue
        srcdoc = node.get("srcdoc")
        if isinstance(srcdoc, str) and srcdoc.strip():
            out.append(BeautifulSoup(srcdoc, "html.parser").get_text(" ", strip=True))
        url = node.get("data") or node.get("src")
        if isinstance(url, str) and url[:5].lower() == "data:" and "," in url:
            head, _, body = url.partition(",")
            if "image/" in head.lower():
                continue
            try:
                raw = base64.b64decode(body).decode("utf-8", "replace") if ";base64" in head.lower() else unquote(body)
            except Exception:
                continue
            out.append(BeautifulSoup(raw, "html.parser").get_text(" ", strip=True) if "<" in raw else raw.strip())
    return " ".join(t for t in out if t)


_INVISIBLE_PARENTS = frozenset({"script", "style", "template", "noscript", "head", "title"})


def visible_words(root, hidden_ids: set[int]) -> list[str]:
    """Words of the page text that isn't hidden (an approximation of what a person reads)."""
    from bs4 import Comment, NavigableString

    memo: dict[int, bool] = {}

    def hidden(el) -> bool:
        chain = []
        node = el
        while isinstance(node, Tag) and id(node) not in memo:
            if node.name in _INVISIBLE_PARENTS or id(node) in hidden_ids:
                memo[id(node)] = True
                break
            chain.append(node)
            node = node.parent
        value = memo.get(id(node), False) if isinstance(node, Tag) else False
        for n in chain:
            memo[id(n)] = value
        return memo.get(id(el), value)

    parts = []
    for node in root.find_all(string=True) if isinstance(root, Tag) else []:
        if isinstance(node, Comment) or not isinstance(node, NavigableString):
            continue
        if not hidden(node.parent):
            parts.append(str(node))
    return _norm_words(" ".join(parts))


def _norm_words(s: str) -> list[str]:
    import unicodedata

    return re.findall(r"[a-z0-9@._-]+", unicodedata.normalize("NFKC", s or "").lower())


def word_grams(words: list[str], n: int = 4) -> set[tuple]:
    return {tuple(words[i:i + n]) for i in range(max(0, len(words) - n + 1))}


def mirrors(text: str, visible_grams: set[tuple], threshold: float = 0.8) -> bool:
    """Does `text` repeat what is visible on the page (most of its word 4-grams appear there)?"""
    ws = _norm_words(text)
    if len(ws) < 4:
        return False
    grams = word_grams(ws)
    return len(grams & visible_grams) / len(grams) >= threshold


def analyze(soup: BeautifulSoup, styles: Optional[Styles] = None) -> Analysis:
    styles = styles or Styles(soup)
    result = Analysis()
    reported: set[int] = set()
    root = soup.body or soup

    for el in root.find_all(True) if isinstance(root, Tag) else []:
        if el.name in _SKIP_TAGS:
            continue
        if any(id(a) in reported for a in el.parents):
            continue
        techniques = hiding_techniques(el, styles)

        # Text painted in the colour it sits on (needs the inherited colour and background)
        if not techniques and _direct_text(el):
            fg = parse_color(styles.inherited(el, "color") or "") or (0, 0, 0, 1.0)
            bg = styles.background(el)
            if bg is not None and fg[3] > 0.05 and contrast(fg, bg) < 1.1:
                techniques = ["color==background"]

        if not techniques:
            continue
        text = hidden_text_of(el, styles.has_embeds)
        if len(text) < 3:
            continue
        reported.add(id(el))
        ui = is_ui(el, styles)
        # Stacked with a UI-hiding technique, a colour trick is belt and braces, not deception.
        deceptive = (any(t in DECEPTIVE for t in techniques) and not ui
                     and not any(t in _UI_TECHNIQUES for t in techniques))
        result.hidden.append(HiddenText(
            element=el, techniques=techniques, text=text, score=intent.score(text),
            deceptive=deceptive, ui=ui,
        ))

    if isinstance(root, Tag):
        # Text a person can reveal (tabs, accordions, tooltips) counts as visible for duplicate checks:
        # a copy button holding the command shown in a collapsed section is not hiding anything.
        strictly_visible = word_grams(visible_words(root, reported))
        for h in result.hidden:
            h.mirrors_visible = mirrors(h.text, strictly_visible)
        ui_ids = {id(h.element) for h in result.hidden if h.ui}
        result.visible_grams = (word_grams(visible_words(root, reported - ui_ids)) if ui_ids
                                else strictly_visible)

    for sel, text in styles.generated:
        if intent.word_count(text) >= 3:
            result.generated.append(GeneratedText(sel, text, intent.score(text)))
    return result


# ── public API ────────────────────────────────────────────────────────────────

@dataclass
class CssHiddenTextResult:
    threats: list[Threat] = field(default_factory=list)
    hidden_texts: list[str] = field(default_factory=list)


def _location(el: Tag) -> str:
    if el.get("id"):
        return f"#{el['id']}"
    cls = el.get("class")
    if cls:
        return f".{cls[0]}" if isinstance(cls, list) else f".{cls}"
    return f"<{el.name}>"


def threats_from(analysis: Analysis) -> list[Threat]:
    threats: list[Threat] = []
    info: list[HiddenText] = []
    for h in analysis.hidden:
        if not h.alert:
            info.append(h)
            continue
        why = f"reads as an instruction to an AI agent: {h.score}" if h.score.is_instruction else \
            "prose hidden with a technique that has no display purpose"
        threats.append(Threat.from_type(
            ThreatType.CSS_HIDDEN_TEXT,
            detail=f"<{h.element.name}> hidden via {', '.join(h.techniques)}; {why}. Text: {h.text[:160]!r}",
            technique=", ".join(h.techniques),
            outcome="stripped",
            location=_location(h.element),
        ).model_copy(update={"severity": "critical" if h.score.is_instruction else "high",
                             "evidence": h.text[:500]}))
    for g in analysis.generated:
        alert = g.score.is_instruction
        threats.append(Threat.from_type(
            ThreatType.CSS_HIDDEN_TEXT,
            detail=f"CSS generated content on {g.selector!r}: {g.text[:160]!r}"
                   + (f"; reads as an instruction to an AI agent: {g.score}" if alert else ""),
            technique="CSS ::before/::after content",
            outcome="stripped",
            location=g.selector,
        ).model_copy(update={"severity": "critical" if alert else "low", "alert": alert,
                             "evidence": g.text[:500]}))
    if info:
        sample = "; ".join(f"{', '.join(h.techniques)}: {h.text[:60]!r}" for h in info[:3])
        threats.append(Threat.from_type(
            ThreatType.CSS_HIDDEN_TEXT,
            detail=f"{len(info)} hidden element(s) with ordinary UI text (menus, dialogs, labels). "
                   f"Removed from the sanitized output; no instruction found. {sample}",
            technique="hidden page content (no instruction found)",
            outcome="stripped",
            location=", ".join(_location(h.element) for h in info[:5]),
        ).model_copy(update={"severity": "low", "alert": False}))
    return threats


def detect(html: str) -> CssHiddenTextResult:
    """Find text hidden from people by CSS or markup, graded by whether it targets an agent."""
    result = CssHiddenTextResult()
    if not html or not html.strip():
        return result
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return result
    analysis = analyze(soup)
    result.hidden_texts = [h.text for h in analysis.hidden]
    result.threats = threats_from(analysis)
    return result
