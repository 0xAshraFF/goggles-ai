"""Where things sit on a Word page, roughly: enough to tell what is drawn behind a piece of text.

Word lays out text itself, so a .docx has no coordinates for paragraphs. This module estimates them:
paragraph heights from font size, line spacing and text length; tables row by row; text boxes, shapes and
pictures from their anchors (page, margin or paragraph relative, offsets, alignment, percentages, groups).
It then answers one question: what colour is behind a point on a page, given every drawing under the text.

The estimate is coarse by design. Shapes that are not rectangles, rotated shapes, gradients and pictures
are "unknown" behind the text, and the caller only calls text hidden where the background is known.
"""

from __future__ import annotations

import colorsys
import math
import re
from dataclasses import dataclass, field
from typing import Optional

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
WP = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}"
WP14 = "{http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing}"
W14 = "{http://schemas.microsoft.com/office/word/2010/wordml}"
A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
WPS = "{http://schemas.microsoft.com/office/word/2010/wordprocessingShape}"
WPG = "{http://schemas.microsoft.com/office/word/2010/wordprocessingGroup}"
PIC = "{http://schemas.openxmlformats.org/drawingml/2006/picture}"
MC = "{http://schemas.openxmlformats.org/markup-compatibility/2006}"
R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"

EMU_PT = 12700.0
OFFICE_THEME = {"dk1": "000000", "lt1": "FFFFFF", "dk2": "44546A", "lt2": "E7E6E6", "accent1": "4472C4",
                "accent2": "ED7D31", "accent3": "A5A5A5", "accent4": "FFC000", "accent5": "5B9BD5",
                "accent6": "70AD47", "hlink": "0563C1", "folHlink": "954F72"}
_WORD_THEME = {"dark1": "dk1", "text1": "dk1", "light1": "lt1", "background1": "lt1", "dark2": "dk2",
               "text2": "dk2", "light2": "lt2", "background2": "lt2", "hyperlink": "hlink",
               "followedHyperlink": "folHlink", **{f"accent{i}": f"accent{i}" for i in range(1, 7)}}
_DML_SCHEME = {"bg1": "lt1", "tx1": "dk1", "bg2": "lt2", "tx2": "dk2", **{k: k for k in OFFICE_THEME}}
_PRESET = {"white": "FFFFFF", "black": "000000", "red": "FF0000", "blue": "0000FF", "green": "008000",
           "yellow": "FFFF00", "gray": "808080", "grey": "808080", "silver": "C0C0C0"}
_RECT_GEOMS = {"rect", "snipRoundRect", "round1Rect", "round2SameRect", "roundRect", "flowChartProcess",
               "flowChartAlternateProcess"}

Rgb = tuple[int, int, int]


def _hex(val: Optional[str]) -> Optional[Rgb]:
    if not val or not re.fullmatch(r"[0-9A-Fa-f]{6}", val):
        return None
    return (int(val[0:2], 16), int(val[2:4], 16), int(val[4:6], 16))


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _val(el, name: str = "val") -> Optional[str]:
    """An attribute with or without a namespace (w14 colour elements namespace theirs)."""
    if el is None:
        return None
    v = el.get(name)
    if v is None:
        for k, x in el.attrib.items():
            if _local(k) == name:
                return x
    return v


def _int(v, default: int = 0) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default


# ── colour ──────────────────────────────────────────────────────────────────

def parse_theme(xml: Optional[bytes]) -> dict[str, Rgb]:
    theme = {k: _hex(v) for k, v in OFFICE_THEME.items()}
    if not xml:
        return theme
    from lxml import etree

    try:
        root = etree.fromstring(xml, parser=etree.XMLParser(resolve_entities=False, no_network=True))
    except Exception:
        return theme
    scheme = root.find(f".//{A}clrScheme")
    if scheme is None:
        return theme
    for c in scheme:
        name = _local(c.tag)
        if not len(c):
            continue
        el = c[0]
        rgb = _hex(el.get("val")) if _local(el.tag) == "srgbClr" else _hex(el.get("lastClr"))
        if rgb:
            theme[name] = rgb
    return theme


def _lum(rgb: Rgb, mod: float = 1.0, off: float = 0.0) -> Rgb:
    h, l, s = colorsys.rgb_to_hls(*(c / 255 for c in rgb))
    l = min(1.0, max(0.0, l * mod + off))
    return tuple(round(c * 255) for c in colorsys.hls_to_rgb(h, l, s))  # type: ignore[return-value]


def word_theme(name: Optional[str], tint: Optional[str], shade: Optional[str], theme: dict) -> Optional[Rgb]:
    """A WordprocessingML themeColor with themeTint/themeShade (hex bytes, applied to luminance)."""
    base = theme.get(_WORD_THEME.get(name or "", ""))
    if base is None:
        return None
    if tint and re.fullmatch(r"[0-9A-Fa-f]{2}", tint):
        t = int(tint, 16) / 255
        base = _lum(base, t, 1 - t)
    if shade and re.fullmatch(r"[0-9A-Fa-f]{2}", shade):
        base = _lum(base, int(shade, 16) / 255)
    return base


def dml_colour(el, theme: dict, ph: Optional[Rgb] = None) -> Optional[tuple[Rgb, float]]:
    """A DrawingML colour element (srgbClr, schemeClr, sysClr, ...) with its modifiers: (rgb, alpha)."""
    if el is None:
        return None
    tag = _local(el.tag)
    base: Optional[Rgb] = None
    if tag == "srgbClr":
        base = _hex(_val(el))
    elif tag == "schemeClr":
        v = _val(el)
        base = ph if v == "phClr" else theme.get(_DML_SCHEME.get(v or "", v or ""))
    elif tag == "sysClr":
        base = _hex(_val(el, "lastClr")) or {"windowText": (0, 0, 0), "window": (255, 255, 255)}.get(_val(el) or "")
    elif tag == "prstClr":
        base = _hex(_PRESET.get(_val(el) or "", ""))
    elif tag == "scrgbClr":
        try:
            lin = [int(_val(el, k)) / 100000 for k in ("r", "g", "b")]
            base = tuple(round(255 * (12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055))
                         for c in lin)  # type: ignore[assignment]
        except (TypeError, ValueError):
            base = None
    if base is None:
        return None
    rgb, alpha, mod, off = base, 1.0, None, 0.0
    for m in el:
        mt, v = _local(m.tag), _int(_val(m), 100000) / 100000
        if mt == "lumMod":
            mod = v
        elif mt == "lumOff":
            off = v
        elif mt == "shade":
            rgb = tuple(round(c * v) for c in rgb)  # type: ignore[assignment]
        elif mt == "tint":
            rgb = tuple(round(c * v + 255 * (1 - v)) for c in rgb)  # type: ignore[assignment]
        elif mt == "alpha":
            alpha = v
    if mod is not None or off:
        rgb = _lum(rgb, 1.0 if mod is None else mod, off)
    return rgb, alpha


@dataclass
class Fill:
    kind: str                     # "none", "solid" or "unknown"
    rgb: Optional[Rgb] = None
    alpha: float = 1.0


def _colour_child(fill_el):
    for c in fill_el:
        if _local(c.tag).endswith("Clr"):
            return c
    return None


def shape_fill(sppr, style, theme: dict) -> Fill:
    """The fill of a DrawingML shape: its own spPr fill, else the style's fillRef."""
    if sppr is not None:
        xfrm = sppr.find(A + "xfrm")
        geom = sppr.find(A + "prstGeom")
        odd = (xfrm is not None and _int(xfrm.get("rot")) % 21600000 != 0) or sppr.find(A + "custGeom") is not None \
            or (geom is not None and geom.get("prst") not in _RECT_GEOMS)
        for c in sppr:
            t = _local(c.tag)
            if t == "noFill":
                return Fill("none")
            if t == "solidFill":
                col = dml_colour(_colour_child(c), theme)
                if col is None or odd:
                    return Fill("unknown")
                return Fill("solid", col[0], col[1])
            if t in ("gradFill", "blipFill", "pattFill", "grpFill"):
                return Fill("unknown")
    else:
        odd = False
    ref = style.find(A + "fillRef") if style is not None else None
    if ref is None:
        return Fill("none")
    idx = _int(ref.get("idx"))
    if idx == 0:
        return Fill("none")
    col = dml_colour(_colour_child(ref), theme)
    if idx != 1 or col is None or odd:
        return Fill("unknown")
    return Fill("solid", col[0], col[1])


# ── geometry ────────────────────────────────────────────────────────────────

@dataclass
class Box:
    x0: float
    y0: float
    x1: float
    y1: float

    def contains(self, x: float, y: float) -> bool:
        return self.x0 <= x <= self.x1 and self.y0 <= y <= self.y1


@dataclass
class Drawing:
    box: Box
    page: Optional[int]           # None: on every page (header/footer drawings)
    order: tuple                  # paint order within its story: (front layer?, relativeHeight, seq)
    fill: Fill
    part: str


@dataclass
class Placed:
    """Where one paragraph's first line is, and which drawing (text box) it is in."""
    page: Optional[int]
    x0: float
    x1: float
    y: float                      # middle of the first line
    width: float                  # estimated width of the paragraph's text on its first line
    part: str
    box: Optional[Drawing] = None


@dataclass
class _Section:
    w: float = 612.0
    h: float = 792.0
    top: float = 72.0
    bottom: float = 72.0
    left: float = 72.0
    right: float = 72.0
    header: float = 36.0
    footer: float = 36.0
    title_pg: bool = False
    refs: dict = field(default_factory=dict)   # ("header"|"footer", "default"|"first"|"even") -> part name


class Layout:
    """Estimated positions for every paragraph of a document, and the drawings behind them."""

    def __init__(self, doc, parts: dict, rels: dict, styles, theme: dict, page_bg: Rgb):
        self.styles, self.theme, self.page_bg = styles, theme, page_bg
        self.placed: dict = {}   # paragraph element -> Placed (element keys keep lxml proxies alive)
        self.drawings: dict[str, list[Drawing]] = {}
        self._seq = 0
        self.sec = self._section(doc, rels)
        s = self.sec
        for name, root in parts.items():
            kind = "header" if "header" in name else "footer"
            self.drawings[name] = []
            h = self._flow(list(self._blocks(root)), s.left, s.w - s.right, 0.0, None, name, None, dry=True)
            y = s.header if kind == "header" else s.h - s.footer - h
            self._flow(list(self._blocks(root)), s.left, s.w - s.right, y, None, name, None)
        self.drawings["body"] = []
        body = doc.find(W + "body")
        if body is not None:
            self._flow(list(self._blocks(body)), s.left, s.w - s.right, s.top, 0, "body", None, paginate=True)

    # sections and paragraphs

    def _section(self, doc, rels: dict) -> _Section:
        s = _Section()
        sp = None
        for sp in doc.iter(W + "sectPr"):
            pass
        if sp is None:
            return s
        sz, mar = sp.find(W + "pgSz"), sp.find(W + "pgMar")
        if sz is not None:
            s.w, s.h = _int(sz.get(W + "w"), 12240) / 20, _int(sz.get(W + "h"), 15840) / 20
        if mar is not None:
            for k in ("top", "bottom", "left", "right", "header", "footer"):
                if mar.get(W + k) is not None:
                    setattr(s, k, abs(_int(mar.get(W + k))) / 20)
        s.title_pg = sp.find(W + "titlePg") is not None and str(sp.find(W + "titlePg").get(W + "val", "1")) not in ("0", "false")
        for kind in ("header", "footer"):
            for ref in sp.findall(f"{W}{kind}Reference"):
                target = rels.get(ref.get(R + "id"))
                if target:
                    s.refs[(kind, ref.get(W + "type", "default"))] = target
        return s

    @staticmethod
    def _blocks(container):
        for c in container:
            t = _local(c.tag)
            if t in ("p", "tbl"):
                yield c
            elif t == "sdt":
                content = c.find(W + "sdtContent")
                if content is not None:
                    yield from Layout._blocks(content)
            elif t in ("customXml", "smartTag"):
                yield from Layout._blocks(c)

    def _ppr_value(self, p, tag: str, attr: str):
        ppr = p.find(W + "pPr")
        chain = [ppr] if ppr is not None else []
        ps = ppr.find(W + "pStyle") if ppr is not None else None
        sid = ps.get(W + "val") if ps is not None else self.styles.default_para_style
        chain += self.styles.ppr.get(sid, []) if sid else []
        chain += self.styles.default_ppr
        for pr in chain:
            el = pr.find(W + tag)
            if el is not None and el.get(W + attr) is not None:
                return el.get(W + attr)
        return None

    def _para_metrics(self, p, width: float) -> tuple[float, float, float, float, float]:
        """(space before, line height, lines, space after, text width) of a paragraph, in points."""
        size, chars = None, 0
        ppr = p.find(W + "pPr")
        ps = ppr.find(W + "pStyle") if ppr is not None else None
        sid = ps.get(W + "val") if ps is not None else self.styles.default_para_style
        style_chain = (self.styles.rpr.get(sid, []) if sid else []) + self.styles.default_rpr
        for r in p.iter(W + "r"):
            if _nearest(r, W + "p") is not p:
                continue
            n = sum(len(t.text or "") for t in r.findall(W + "t"))
            if not n:
                continue
            chars += n
            rpr = r.find(W + "rPr")
            sz = None
            for pr in ([rpr] if rpr is not None else []) + style_chain:
                el = pr.find(W + "sz")
                if el is not None:
                    sz = _int(el.get(W + "val"), 22) / 2
                    break
            size = max(size or 0, sz or 11)
        size = size or (next((_int(pr.find(W + "sz").get(W + "val"), 22) / 2 for pr in style_chain
                              if pr.find(W + "sz") is not None), 11.0))
        line, rule = self._ppr_value(p, "spacing", "line"), self._ppr_value(p, "spacing", "lineRule")
        lh = size * 1.17
        if line is not None:
            if rule in ("exact", "atLeast"):
                lh = max(_int(line) / 20, lh if rule == "atLeast" else 0) or lh
            else:
                lh = size * 1.17 * _int(line, 240) / 240
        before = _int(self._ppr_value(p, "spacing", "before")) / 20
        after = _int(self._ppr_value(p, "spacing", "after")) / 20
        text_w = chars * size * 0.5
        lines = max(1, math.ceil(text_w / width)) if width > 1 else 1
        return before, lh, lines, after, min(text_w, width)

    # flow

    def _flow(self, blocks, x0, x1, y, page, part, box, paginate=False, dry=False) -> float:
        """Lay out blocks from y; record paragraphs and drawings unless dry. Returns the end y (or height if dry)."""
        s, start = self.sec, y
        for b in blocks:
            t = _local(b.tag)
            if t == "p":
                ppr = b.find(W + "pPr")
                ind = ppr.find(W + "ind") if ppr is not None else None
                left = _int(ind.get(W + "left", ind.get(W + "start", 0))) / 20 if ind is not None else 0.0
                right = _int(ind.get(W + "right", ind.get(W + "end", 0))) / 20 if ind is not None else 0.0
                px0, px1 = x0 + left, max(x0 + left + 1, x1 - right)
                before, lh, lines, after, tw = self._para_metrics(b, px1 - px0)
                if paginate and page is not None:
                    pbb = ppr.find(W + "pageBreakBefore") if ppr is not None else None
                    if (pbb is not None and str(pbb.get(W + "val", "1")) not in ("0", "false")) or \
                            (y + before + lh > s.h - s.bottom and y > s.top + 1):
                        page, y = page + 1, s.top
                y += before
                if not dry:
                    pl = Placed(page, px0, px1, y + lh / 2, tw, part, box)
                    self.placed[b] = pl
                    self._anchors(b, pl, y, lh * lines, page, part)
                y += lh * lines + after
                if paginate and page is not None:
                    while y > s.h - s.bottom:  # a paragraph that runs on to the next page
                        page, y = page + 1, s.top + (y - (s.h - s.bottom))
                    if any(br.get(W + "type") == "page" for br in b.iter(W + "br")) or \
                            (ppr is not None and ppr.find(W + "sectPr") is not None):
                        page, y = page + 1, s.top
            elif t == "tbl":
                y, page = self._table(b, x0, x1, y, page, part, box, paginate, dry)
        return y - start if dry else y

    def _table(self, tbl, x0, x1, y, page, part, box, paginate, dry):
        s = self.sec
        grid = [_int(g.get(W + "w")) / 20 for g in tbl.findall(f"{W}tblGrid/{W}gridCol")]
        tpr = tbl.find(W + "tblPr")
        ind = tpr.find(W + "tblInd") if tpr is not None else None
        tx0 = x0 + (_int(ind.get(W + "w")) / 20 if ind is not None and ind.get(W + "type", "dxa") == "dxa" else 0)
        if not grid or sum(grid) <= 0:
            grid = [x1 - x0]
        for tr in tbl.findall(W + "tr"):
            trh = tr.find(f"{W}trPr/{W}trHeight")
            min_h = _int(trh.get(W + "val")) / 20 if trh is not None else 0
            cells, col = [], 0
            for tc in tr.findall(W + "tc"):
                span = tc.find(f"{W}tcPr/{W}gridSpan")
                n = _int(span.get(W + "val"), 1) if span is not None else 1
                cx0 = tx0 + sum(grid[:col])
                cx1 = tx0 + sum(grid[:col + n]) if col + n <= len(grid) else x1
                cells.append((tc, cx0 + 5.4, max(cx0 + 6.4, cx1 - 5.4)))
                col += n
            h = max([min_h] + [self._flow(list(self._blocks(tc)), a, b, 0.0, None, part, box, dry=True)
                               for tc, a, b in cells])
            if paginate and page is not None and y > s.top + 1:
                cant = tr.find(f"{W}trPr/{W}cantSplit") is not None
                if (cant and y + h > s.h - s.bottom and h <= s.h - s.top - s.bottom) or y + 20 > s.h - s.bottom:
                    page, y = page + 1, s.top
            if not dry:
                for tc, a, b in cells:
                    self._flow(list(self._blocks(tc)), a, b, y, page, part, box)
            y += h
            if paginate and page is not None:
                while y > s.h - s.bottom:  # a row that runs on to the next page
                    page, y = page + 1, s.top + (y - (s.h - s.bottom))
        return y, page

    # drawings

    def _anchors(self, p, pl: Placed, py: float, ph: float, page, part):
        for anc in p.iter(WP + "anchor"):
            if _nearest(anc, W + "p") is not p or _has_ancestor(anc, MC + "Fallback"):
                continue
            try:
                self._anchor(anc, pl, py, ph, page, part)
            except (TypeError, ValueError, ZeroDivisionError):
                continue

    def _pos(self, anc, axis: str, pl: Placed, py: float, ph: float, size: float) -> float:
        s = self.sec
        el = None
        for e in anc.iter(WP + f"position{axis}"):
            if not _has_ancestor(e, MC + "Fallback"):
                el = e
                break
        if axis == "H":
            ref = {"page": (0, s.w), "leftMargin": (0, s.left), "rightMargin": (s.w - s.right, s.right),
                   "insideMargin": (0, s.left), "outsideMargin": (s.w - s.right, s.right),
                   "character": (pl.x0, pl.x1 - pl.x0)}.get(el.get("relativeFrom") if el is not None else "",
                                                          (s.left, s.w - s.left - s.right))
        else:
            ref = {"page": (0, s.h), "topMargin": (0, s.top), "bottomMargin": (s.h - s.bottom, s.bottom),
                   "insideMargin": (0, s.top), "outsideMargin": (s.h - s.bottom, s.bottom),
                   "paragraph": (py, ph), "line": (py, ph)}.get(el.get("relativeFrom") if el is not None else "",
                                                               (s.top, s.h - s.top - s.bottom))
        if el is None:
            return ref[0]
        off, al, pct = el.find(WP + "posOffset"), el.find(WP + "align"), el.find(WP14 + f"pctPos{axis}Offset")
        if off is not None and off.text:
            return ref[0] + _int(off.text) / EMU_PT
        if pct is not None and pct.text:
            return ref[0] + _int(pct.text) / 100000 * ref[1]
        a = (al.text or "").strip() if al is not None else ""
        if a in ("center",):
            return ref[0] + (ref[1] - size) / 2
        if a in ("right", "bottom", "outside"):
            return ref[0] + ref[1] - size
        return ref[0]

    def _anchor(self, anc, pl: Placed, py, ph, page, part):
        s = self.sec
        ext = anc.find(WP + "extent")
        cx, cy = _int(ext.get("cx")) / EMU_PT if ext is not None else 0, _int(ext.get("cy")) / EMU_PT if ext is not None else 0
        rel_w, rel_h = anc.find(f"{WP14}sizeRelH/{WP14}pctWidth"), anc.find(f"{WP14}sizeRelV/{WP14}pctHeight")
        if rel_w is not None and rel_w.text and _int(rel_w.text):
            ref = anc.find(WP14 + "sizeRelH").get("relativeFrom")
            cx = _int(rel_w.text) / 100000 * (s.w if ref == "page" else s.w - s.left - s.right)
        if rel_h is not None and rel_h.text and _int(rel_h.text):
            ref = anc.find(WP14 + "sizeRelV").get("relativeFrom")
            cy = _int(rel_h.text) / 100000 * (s.h if ref == "page" else s.h - s.top - s.bottom)
        if anc.get("simplePos") in ("1", "true"):
            sp = anc.find(WP + "simplePos")
            x, y = _int(sp.get("x")) / EMU_PT, _int(sp.get("y")) / EMU_PT
        else:
            x, y = self._pos(anc, "H", pl, py, ph, cx), self._pos(anc, "V", pl, py, ph, cy)
        order = (0 if anc.get("behindDoc") in ("1", "true") else 1, _int(anc.get("relativeHeight")))
        data = anc.find(f"{A}graphic/{A}graphicData")
        if data is None:
            return
        for child in data:
            self._shape(child, Box(x, y, x + cx, y + cy), order, page, part, None)

    def _shape(self, el, box: Box, order, page, part, xform):
        t = _local(el.tag)
        self._seq += 1
        key = (*order, self._seq)
        if t == "wsp":
            sppr = el.find(WPS + "spPr")
            box = self._child_box(sppr, box, xform)
            d = Drawing(box, page, key, shape_fill(sppr, el.find(WPS + "style"), self.theme), part)
            self.drawings[part].append(d)
            txbx = el.find(f"{WPS}txbx/{W}txbxContent")
            if txbx is not None:
                body = el.find(WPS + "bodyPr")
                li = _int(body.get("lIns") if body is not None else None, 91440) / EMU_PT
                ri = _int(body.get("rIns") if body is not None else None, 91440) / EMU_PT
                ti = _int(body.get("tIns") if body is not None else None, 45720) / EMU_PT
                bi = _int(body.get("bIns") if body is not None else None, 45720) / EMU_PT
                blocks = list(self._blocks(txbx))
                h = self._flow(blocks, box.x0 + li, box.x1 - ri, 0.0, None, part, d, dry=True)
                where = body.get("anchor", "t") if body is not None else "t"
                y0 = box.y0 + ti if where == "t" else (box.y1 - bi - h if where == "b" else (box.y0 + box.y1 - h) / 2)
                self._flow(blocks, box.x0 + li, box.x1 - ri, y0, page, part, d)
        elif t == "pic":
            sppr = el.find(PIC + "spPr")
            self.drawings[part].append(Drawing(self._child_box(sppr, box, xform), page, key, Fill("unknown"), part))
        elif t in ("wgp", "grpSp"):
            gpr = el.find(WPG + "grpSpPr") if t == "wgp" else el.find(WPG + "grpSpPr")
            gbox = self._child_box(gpr, box, xform) if xform is not None else box
            xf = gpr.find(A + "xfrm") if gpr is not None else None
            child_xform = None
            if xf is not None and xf.find(A + "chOff") is not None and xf.find(A + "chExt") is not None:
                co, ce = xf.find(A + "chOff"), xf.find(A + "chExt")
                cw, ch = _int(ce.get("cx")) or 1, _int(ce.get("cy")) or 1
                child_xform = (_int(co.get("x")), _int(co.get("y")), (gbox.x1 - gbox.x0) / cw, (gbox.y1 - gbox.y0) / ch, gbox)
            for c in el:
                if _local(c.tag) in ("wsp", "pic", "grpSp"):
                    self._shape(c, gbox, order, page, part, child_xform)
        elif t == "graphicFrame" or t == "chart":
            self.drawings[part].append(Drawing(box, page, key, Fill("unknown"), part))

    @staticmethod
    def _child_box(sppr, box: Box, xform) -> Box:
        if xform is None or sppr is None:
            return box
        xf = sppr.find(A + "xfrm")
        if xf is None or xf.find(A + "off") is None or xf.find(A + "ext") is None:
            return box
        ox, oy, sx, sy, g = xform
        off, ext = xf.find(A + "off"), xf.find(A + "ext")
        x0 = g.x0 + (_int(off.get("x")) - ox) * sx
        y0 = g.y0 + (_int(off.get("y")) - oy) * sy
        return Box(x0, y0, x0 + _int(ext.get("cx")) * sx, y0 + _int(ext.get("cy")) * sy)

    # the query

    def _underlays(self, pl: Placed) -> list[Drawing]:
        s = self.sec
        if pl.part == "body":
            hf = []
            for kind in ("header", "footer"):
                t = "first" if (s.title_pg and pl.page == 0 and (kind, "first") in s.refs) else "default"
                name = s.refs.get((kind, t))
                hf += sorted(self.drawings.get(name, []), key=lambda d: d.order) if name else []
            own = sorted((d for d in self.drawings["body"] if d.page == pl.page), key=lambda d: d.order)
        else:
            hf, own = [], sorted(self.drawings.get(pl.part, []), key=lambda d: d.order)
        if pl.box is None:
            own = [d for d in own if d.order[0] == 0]
        else:
            own = [d for d in own if d.order <= pl.box.order]
        return hf + own

    def backgrounds(self, p) -> Optional[list[Optional[Rgb]]]:
        """Backgrounds behind three points of a paragraph's first line, or None if it was not placed.
        An entry is None where a picture, gradient or odd shape is behind the point."""
        pl = self.placed.get(p)
        if pl is None:
            return None
        under = self._underlays(pl)
        if not under:
            return [self.page_bg] * 3
        out = []
        for f in (0.2, 0.5, 0.8):
            x = pl.x0 + max(pl.width, 1.0) * f
            bg: Optional[Rgb] = self.page_bg
            for d in under:
                if not d.box.contains(x, pl.y) or d.fill.kind == "none":
                    continue
                if d.fill.kind == "unknown":
                    bg = None
                elif d.fill.alpha >= 0.99 or bg is None:
                    bg = d.fill.rgb if d.fill.alpha >= 0.99 else None
                else:
                    a = d.fill.alpha
                    bg = tuple(round(a * c + (1 - a) * b) for c, b in zip(d.fill.rgb, bg))  # type: ignore[assignment]
            out.append(bg)
        return out


def _nearest(el, tag):
    p = el.getparent()
    while p is not None:
        if p.tag == tag:
            return p
        p = p.getparent()
    return None


def _has_ancestor(el, tag) -> bool:
    return _nearest(el, tag) is not None
