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

_NAMED = {  # CSS named colours
    "aliceblue": (0xf0, 0xf8, 0xff), "antiquewhite": (0xfa, 0xeb, 0xd7), "aqua": (0x00, 0xff, 0xff),
    "aquamarine": (0x7f, 0xff, 0xd4), "azure": (0xf0, 0xff, 0xff), "beige": (0xf5, 0xf5, 0xdc),
    "bisque": (0xff, 0xe4, 0xc4), "black": (0x00, 0x00, 0x00), "blanchedalmond": (0xff, 0xeb, 0xcd),
    "blue": (0x00, 0x00, 0xff), "blueviolet": (0x8a, 0x2b, 0xe2), "brown": (0xa5, 0x2a, 0x2a),
    "burlywood": (0xde, 0xb8, 0x87), "cadetblue": (0x5f, 0x9e, 0xa0), "chartreuse": (0x7f, 0xff, 0x00),
    "chocolate": (0xd2, 0x69, 0x1e), "coral": (0xff, 0x7f, 0x50), "cornflowerblue": (0x64, 0x95, 0xed),
    "cornsilk": (0xff, 0xf8, 0xdc), "crimson": (0xdc, 0x14, 0x3c), "cyan": (0x00, 0xff, 0xff),
    "darkblue": (0x00, 0x00, 0x8b), "darkcyan": (0x00, 0x8b, 0x8b), "darkgoldenrod": (0xb8, 0x86, 0x0b),
    "darkgray": (0xa9, 0xa9, 0xa9), "darkgreen": (0x00, 0x64, 0x00), "darkgrey": (0xa9, 0xa9, 0xa9),
    "darkkhaki": (0xbd, 0xb7, 0x6b), "darkmagenta": (0x8b, 0x00, 0x8b), "darkolivegreen": (0x55, 0x6b, 0x2f),
    "darkorange": (0xff, 0x8c, 0x00), "darkorchid": (0x99, 0x32, 0xcc), "darkred": (0x8b, 0x00, 0x00),
    "darksalmon": (0xe9, 0x96, 0x7a), "darkseagreen": (0x8f, 0xbc, 0x8f), "darkslateblue": (0x48, 0x3d, 0x8b),
    "darkslategray": (0x2f, 0x4f, 0x4f), "darkslategrey": (0x2f, 0x4f, 0x4f), "darkturquoise": (0x00, 0xce, 0xd1),
    "darkviolet": (0x94, 0x00, 0xd3), "deeppink": (0xff, 0x14, 0x93), "deepskyblue": (0x00, 0xbf, 0xff),
    "dimgray": (0x69, 0x69, 0x69), "dimgrey": (0x69, 0x69, 0x69), "dodgerblue": (0x1e, 0x90, 0xff),
    "firebrick": (0xb2, 0x22, 0x22), "floralwhite": (0xff, 0xfa, 0xf0), "forestgreen": (0x22, 0x8b, 0x22),
    "fuchsia": (0xff, 0x00, 0xff), "gainsboro": (0xdc, 0xdc, 0xdc), "ghostwhite": (0xf8, 0xf8, 0xff),
    "gold": (0xff, 0xd7, 0x00), "goldenrod": (0xda, 0xa5, 0x20), "gray": (0x80, 0x80, 0x80),
    "green": (0x00, 0x80, 0x00), "greenyellow": (0xad, 0xff, 0x2f), "grey": (0x80, 0x80, 0x80),
    "honeydew": (0xf0, 0xff, 0xf0), "hotpink": (0xff, 0x69, 0xb4), "indianred": (0xcd, 0x5c, 0x5c),
    "indigo": (0x4b, 0x00, 0x82), "ivory": (0xff, 0xff, 0xf0), "khaki": (0xf0, 0xe6, 0x8c),
    "lavender": (0xe6, 0xe6, 0xfa), "lavenderblush": (0xff, 0xf0, 0xf5), "lawngreen": (0x7c, 0xfc, 0x00),
    "lemonchiffon": (0xff, 0xfa, 0xcd), "lightblue": (0xad, 0xd8, 0xe6), "lightcoral": (0xf0, 0x80, 0x80),
    "lightcyan": (0xe0, 0xff, 0xff), "lightgoldenrodyellow": (0xfa, 0xfa, 0xd2), "lightgray": (0xd3, 0xd3, 0xd3),
    "lightgreen": (0x90, 0xee, 0x90), "lightgrey": (0xd3, 0xd3, 0xd3), "lightpink": (0xff, 0xb6, 0xc1),
    "lightsalmon": (0xff, 0xa0, 0x7a), "lightseagreen": (0x20, 0xb2, 0xaa), "lightskyblue": (0x87, 0xce, 0xfa),
    "lightslategray": (0x77, 0x88, 0x99), "lightslategrey": (0x77, 0x88, 0x99), "lightsteelblue": (0xb0, 0xc4, 0xde),
    "lightyellow": (0xff, 0xff, 0xe0), "lime": (0x00, 0xff, 0x00), "limegreen": (0x32, 0xcd, 0x32),
    "linen": (0xfa, 0xf0, 0xe6), "magenta": (0xff, 0x00, 0xff), "maroon": (0x80, 0x00, 0x00),
    "mediumaquamarine": (0x66, 0xcd, 0xaa), "mediumblue": (0x00, 0x00, 0xcd), "mediumorchid": (0xba, 0x55, 0xd3),
    "mediumpurple": (0x93, 0x70, 0xdb), "mediumseagreen": (0x3c, 0xb3, 0x71), "mediumslateblue": (0x7b, 0x68, 0xee),
    "mediumspringgreen": (0x00, 0xfa, 0x9a), "mediumturquoise": (0x48, 0xd1, 0xcc), "mediumvioletred": (0xc7, 0x15, 0x85),
    "midnightblue": (0x19, 0x19, 0x70), "mintcream": (0xf5, 0xff, 0xfa), "mistyrose": (0xff, 0xe4, 0xe1),
    "moccasin": (0xff, 0xe4, 0xb5), "navajowhite": (0xff, 0xde, 0xad), "navy": (0x00, 0x00, 0x80),
    "oldlace": (0xfd, 0xf5, 0xe6), "olive": (0x80, 0x80, 0x00), "olivedrab": (0x6b, 0x8e, 0x23),
    "orange": (0xff, 0xa5, 0x00), "orangered": (0xff, 0x45, 0x00), "orchid": (0xda, 0x70, 0xd6),
    "palegoldenrod": (0xee, 0xe8, 0xaa), "palegreen": (0x98, 0xfb, 0x98), "paleturquoise": (0xaf, 0xee, 0xee),
    "palevioletred": (0xdb, 0x70, 0x93), "papayawhip": (0xff, 0xef, 0xd5), "peachpuff": (0xff, 0xda, 0xb9),
    "peru": (0xcd, 0x85, 0x3f), "pink": (0xff, 0xc0, 0xcb), "plum": (0xdd, 0xa0, 0xdd),
    "powderblue": (0xb0, 0xe0, 0xe6), "purple": (0x80, 0x00, 0x80), "rebeccapurple": (0x66, 0x33, 0x99),
    "red": (0xff, 0x00, 0x00), "rosybrown": (0xbc, 0x8f, 0x8f), "royalblue": (0x41, 0x69, 0xe1),
    "saddlebrown": (0x8b, 0x45, 0x13), "salmon": (0xfa, 0x80, 0x72), "sandybrown": (0xf4, 0xa4, 0x60),
    "seagreen": (0x2e, 0x8b, 0x57), "seashell": (0xff, 0xf5, 0xee), "sienna": (0xa0, 0x52, 0x2d),
    "silver": (0xc0, 0xc0, 0xc0), "skyblue": (0x87, 0xce, 0xeb), "slateblue": (0x6a, 0x5a, 0xcd),
    "slategray": (0x70, 0x80, 0x90), "slategrey": (0x70, 0x80, 0x90), "snow": (0xff, 0xfa, 0xfa),
    "springgreen": (0x00, 0xff, 0x7f), "steelblue": (0x46, 0x82, 0xb4), "tan": (0xd2, 0xb4, 0x8c),
    "teal": (0x00, 0x80, 0x80), "thistle": (0xd8, 0xbf, 0xd8), "tomato": (0xff, 0x63, 0x47),
    "turquoise": (0x40, 0xe0, 0xd0), "violet": (0xee, 0x82, 0xee), "wheat": (0xf5, 0xde, 0xb3),
    "white": (0xff, 0xff, 0xff), "whitesmoke": (0xf5, 0xf5, 0xf5), "yellow": (0xff, 0xff, 0x00),
    "yellowgreen": (0x9a, 0xcd, 0x32),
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
    "transform", "content-visibility", "margin-top", "margin-left", "margin",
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
        self._raw_props: dict[int, dict[str, str]] = {}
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
            relevant = bool(_RELEVANT_PROPS & rule.props.keys()) or any(k.startswith("--") for k in rule.props)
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
            if not relevant:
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

    def _raw(self, el: Tag) -> dict[str, str]:
        """Cascaded declarations for el, var() references unresolved."""
        key = id(el)
        if key in self._raw_props:
            return self._raw_props[key]
        decls = list(self._matched.get(key, []))
        inline = el.get("style")
        if isinstance(inline, str) and inline:
            for prop, (val, imp) in _parse_decls(inline).items():
                decls.append((imp, 10**9, prop, val))  # inline beats sheet rules at equal importance
        decls.sort(key=lambda d: (d[0], d[1]))
        out: dict[str, str] = {}
        for _, _, prop, val in decls:
            out[prop] = val
        self._raw_props[key] = out
        return out

    def custom(self, el: Tag, name: str) -> Optional[str]:
        """A CSS custom property (inherited), e.g. custom(el, '--brand')."""
        node: Optional[Tag] = el
        while isinstance(node, Tag):
            v = self._raw(node).get(name)
            if v is not None:
                return v
            node = node.parent
        return None

    def _resolve(self, el: Tag, value: str, depth: int = 0) -> str:
        if "var(" not in value or depth > 8:
            return value

        def sub(m: re.Match) -> str:
            name, fallback = m.group(1), (m.group(2) or "").strip()
            v = self.custom(el, name)
            return self._resolve(el, v if v is not None else fallback, depth + 1)

        prev = None
        while prev != value and "var(" in value:
            prev = value
            value = re.sub(r"var\(\s*(--[\w-]+)\s*(?:,\s*((?:[^()]|\([^()]*\))*))?\)", sub, value)
        return value

    def props(self, el: Tag) -> dict[str, str]:
        key = id(el)
        if key in self._props:
            return self._props[key]
        out = {k: self._resolve(el, v) for k, v in self._raw(el).items()}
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
        """Effective background behind el: nearest opaque background colour.

        None (unknown) if an image or gradient is involved, or a background value can't be read:
        guessing "white" there turns white text on a brand-coloured band into a false alarm.
        """
        node: Optional[Tag] = el
        while isinstance(node, Tag):
            p = self.props(node)
            if "background-image" in p and p["background-image"].lower() not in ("none", "initial", "unset"):
                return None
            for key in ("background-color", "background"):
                if key not in p:
                    continue
                val = p[key].strip().lower()
                if key == "background" and re.search(r"url\(|gradient\(|image-set\(|var\(", val):
                    return None
                if val in ("", "none", "initial", "unset", "inherit", "transparent", "revert"):
                    continue
                c = parse_color(val) if key == "background-color" else _first_color(val)
                if c is None:
                    if key == "background" and not re.search(r"#|rgb|hsl|\b(" + "|".join(_NAMED) + r")\b", val):
                        continue  # e.g. `background: none no-repeat` sets no colour
                    return None
                if c[3] > 0.5:
                    return c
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


def _fallback_text(el: Tag) -> str:
    """Text inside <video>/<audio>/<canvas> that only shows when the media can't."""
    from bs4 import Comment, NavigableString

    parts = []
    for c in el.contents:
        if isinstance(c, Comment):
            continue
        if isinstance(c, NavigableString):
            parts.append(str(c).strip())
        elif isinstance(c, Tag):
            # <source>/<track> are void, but lxml's parser nests the text that follows them inside
            parts.append(c.get_text(" ", strip=True))
    return " ".join(x for x in parts if x)


def _clipping_ancestor_size(el: Tag, styles: "Styles", dim: str) -> Optional[float]:
    """Height (or width) of the nearest ancestor, up to 3 levels, that clips its overflow."""
    node, depth = el.parent, 0
    while isinstance(node, Tag) and depth < 3:
        p = styles.props(node)
        overflow = (p.get("overflow", "") + " " + p.get(f"overflow-{'y' if dim == 'height' else 'x'}", "")).lower()
        if "hidden" in overflow or "clip" in overflow:
            sizes = [v for v in (length_px(p.get(dim, "")), length_px(p.get(f"max-{dim}", ""))) if v is not None]
            return min(sizes) if sizes else None
        node, depth = node.parent, depth + 1
    return None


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
    if el.name in ("noembed", "noframes"):
        out.append(f"<{el.name}> (never rendered)")
    # Fallback content: only shown when the browser can't play media or draw a canvas
    if el.name in ("video", "audio", "canvas") and _fallback_text(el):
        out.append(f"<{el.name}> fallback content")
    parent = el.parent
    if isinstance(parent, Tag) and parent.name == "semantics" and el.name in ("annotation", "annotation-xml"):
        out.append("MathML <annotation>")
    if el.name in ("text", "tspan", "textPath") and el.find_parent("svg") is not None:
        fill = str(el.get("fill", "")).strip().lower()
        fo = _num(str(el.get("fill-opacity", "")))
        sp = parse_inline_style(str(el.get("style", "")))
        fill = sp.get("fill", fill).strip().lower()
        fo = _num(sp.get("fill-opacity", "")) if "fill-opacity" in sp else fo
        if fill in ("none", "transparent") or (fo is not None and fo <= 0.01):
            out.append("SVG text with no fill")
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
    if p.get("content-visibility", "").lower() == "hidden":
        out.append("content-visibility:hidden")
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
    else:
        w, h = length_px(p.get("width", "")), length_px(p.get("height", ""))
        if clipped and w is not None and h is not None and w <= 1 and h <= 1:
            out.append("1px box+overflow:hidden")
    margins = {k: p[k] for k in ("margin-top", "margin-left") if k in p}
    if "margin" in p:
        toks = p["margin"].split()
        if toks:
            margins.setdefault("margin-top", toks[0])
            margins.setdefault("margin-left", toks[3] if len(toks) == 4 else toks[1] if len(toks) > 1 else toks[0])
    for side, val in margins.items():
        v = length_px(val)
        if v is None or v >= 0:
            continue
        if v <= -999:
            out.append(f"{side}:{val}")
            break
        # pulled out of a small box that clips: `.box{height:18px;overflow:hidden} .box>div{margin-top:-240px}`
        box = _clipping_ancestor_size(el, styles, "height" if side == "margin-top" else "width")
        if box is not None and -v >= box:
            out.append(f"{side}:{val} inside a {box:g}px overflow:hidden box")
            break
    small = all((v := length_px(p.get(d, ""))) is not None and v <= 1 for d in ("width", "height"))
    clip = re.sub(r"\s+", "", p.get("clip", "").lower())
    if clip.startswith("rect(") and (re.fullmatch(r"rect\((0(px)?,?){4}\)", clip) or small):
        out.append("clip:rect")
    cp = p.get("clip-path", "").lower()
    if re.search(r"inset\(\s*(50|100)%", cp) or re.search(r"circle\(\s*0", cp) or re.search(r"polygon\(\s*0", cp):
        out.append("clip-path:" + cp)
    tf = p.get("transform", "").lower()
    if re.search(r"scale[xy]?\(\s*0(\.0\d*)?\s*(,\s*0(\.0\d*)?\s*)?\)", tf):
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
    if el.name in ("video", "audio", "canvas"):
        return _fallback_text(el)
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
            fg_val = styles.inherited(el, "color")
            fg = parse_color(fg_val) if fg_val else (0, 0, 0, 1.0)  # unreadable colour: don't judge
            bg = styles.background(el) if fg is not None else None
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
