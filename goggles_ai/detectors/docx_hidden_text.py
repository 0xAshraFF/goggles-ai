"""Text in a Word (.docx) file that a person reading it would not see.

Reads the WordprocessingML directly (zip + lxml), resolving run formatting
through document defaults, paragraph and character styles (with `basedOn`
chains) and direct formatting, and checks each run:

  hidden text (w:vanish)      Word's "Hidden" font effect; off in print and normal view
  colour==background          text colour within 1.2:1 contrast of what is behind it:
                              run shading or highlight, paragraph shading, table-cell
                              shading, the page background, else white
  tiny font                   under 2 pt
  off-page text box           an anchored text box positioned outside the page
  hidden VML shape            legacy text box with visibility:hidden or far off-page

Body, headers, footers, footnotes and endnotes are read. Deleted tracked
changes are skipped; field codes are not text. Theme colours are resolved
against Word's default Office theme (`background1` = white, `text1` = black).
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Optional

from goggles_ai.detectors.document_hidden_text import DocAnalysis, HiddenRun, merge_runs
from goggles_ai.detectors.docx_layout import Layout, dml_colour, parse_theme, word_theme

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
WP = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}"
V = "{urn:schemas-microsoft-com:vml}"
MC = "{http://schemas.openxmlformats.org/markup-compatibility/2006}"

TINY_HALF_POINTS = 4  # 2 pt
W14 = "{http://schemas.microsoft.com/office/word/2010/wordml}"

# Round 7 reading fixes. Each can be switched off to measure what it changed; all are on in use.
FIXES = {
    "theme": True,          # theme colours from the file's own theme, with themeTint/themeShade
    "text_fill": True,      # Word 2010+ text fill (w14:textFill), which Word paints instead of w:color
    "style_shading": True,  # paragraph shading set by a paragraph style, and table-level shading
    "table_style": True,    # cell shading and text colour from the table style (header row, bands, ...)
    "drawings": True,       # text boxes, shapes and pictures behind the text, from estimated positions
}
LOW_CONTRAST = 1.2
_MAX_XML = 50 * 1024 * 1024
_THEME = {"background1": "FFFFFF", "light1": "FFFFFF", "bg1": "FFFFFF", "text1": "000000", "dark1": "000000",
          "tx1": "000000", "background2": "E7E6E6", "text2": "44546A"}
_HIGHLIGHT = {"white": "FFFFFF", "black": "000000", "yellow": "FFFF00", "green": "00FF00", "cyan": "00FFFF",
              "magenta": "FF00FF", "blue": "0000FF", "red": "FF0000", "darkBlue": "000080", "darkCyan": "008080",
              "darkGreen": "008000", "darkMagenta": "800080", "darkRed": "800000", "darkYellow": "808000",
              "darkGray": "808080", "lightGray": "C0C0C0"}


def _on(el) -> bool:
    """A WordprocessingML toggle property: present and not w:val=false/0/off."""
    if el is None:
        return False
    return str(el.get(W + "val", "true")).lower() not in ("false", "0", "off", "none")


def _hex(val: Optional[str]) -> Optional[tuple[int, int, int]]:
    if not val or not re.fullmatch(r"[0-9A-Fa-f]{6}", val):
        return None
    return (int(val[0:2], 16), int(val[2:4], 16), int(val[4:6], 16))


def _contrast(a, b) -> float:
    from goggles_ai.detectors.css_hidden_text import contrast

    return contrast((*a, 1.0), (*b, 1.0))


class _Styles:
    def __init__(self, xml: Optional[bytes]):
        self.rpr: dict[str, list] = {}       # styleId -> [rPr elements, own first then basedOn chain]
        self.ppr: dict[str, list] = {}       # styleId -> [pPr elements, likewise]
        self.table: dict[str, list] = {}     # table styleId -> [style elements, own first then basedOn chain]
        self.default_rpr = []
        self.default_ppr = []
        self.default_para_style = None
        self.default_table_style = None
        if not xml:
            return
        from lxml import etree

        root = etree.fromstring(xml, parser=etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False))
        d = root.find(f"{W}docDefaults/{W}rPrDefault/{W}rPr")
        if d is not None:
            self.default_rpr = [d]
        dp = root.find(f"{W}docDefaults/{W}pPrDefault/{W}pPr")
        if dp is not None:
            self.default_ppr = [dp]
        raw: dict[str, tuple[Optional[object], Optional[str]]] = {}
        els: dict[str, object] = {}
        for st in root.findall(f"{W}style"):
            sid = st.get(W + "styleId")
            if not sid:
                continue
            based = st.find(f"{W}basedOn")
            raw[sid] = (st.find(f"{W}rPr"), based.get(W + "val") if based is not None else None)
            els[sid] = st
            if st.get(W + "type") == "paragraph" and _on_attr(st.get(W + "default")):
                self.default_para_style = sid
            if st.get(W + "type") == "table" and _on_attr(st.get(W + "default")):
                self.default_table_style = sid
        for sid in raw:
            chain, pchain, schain, seen, cur = [], [], [], set(), sid
            while cur and cur in raw and cur not in seen:
                seen.add(cur)
                schain.append(els[cur])
                ppr = els[cur].find(f"{W}pPr")
                if ppr is not None:
                    pchain.append(ppr)
                r, cur = raw[cur]
                if r is not None:
                    chain.append(r)
            self.rpr[sid] = chain
            self.ppr[sid] = pchain
            if els[sid].get(W + "type") == "table":
                self.table[sid] = schain


def _on_attr(v: Optional[str]) -> bool:
    return v is not None and v.lower() in ("1", "true", "on")


def _prop(rprs: list, tag: str):
    """The effective element `tag` from a list of rPr, most specific first."""
    for r in rprs:
        el = r.find(W + tag)
        if el is not None:
            return el
    return None


def _ancestor(el, tag: str):
    p = el.getparent()
    while p is not None:
        if p.tag == tag:
            return p
        p = p.getparent()
    return None


def _shading(el, theme: Optional[dict] = None) -> Optional[tuple[int, int, int]]:
    shd = el.find(W + "shd") if el is not None else None
    return _shd_colour(shd, theme)


def _shd_colour(shd, theme: Optional[dict] = None) -> Optional[tuple[int, int, int]]:
    """The colour a w:shd paints: its fill, or its pattern colour for solid and percentage patterns."""
    if shd is None:
        return None
    fill = shd.get(W + "fill")
    rgb = _hex(fill) if fill and fill.lower() != "auto" else None
    if rgb is None and theme is not None and shd.get(W + "themeFill"):
        rgb = word_theme(shd.get(W + "themeFill"), shd.get(W + "themeFillTint"), shd.get(W + "themeFillShade"), theme)
    if theme is not None:  # the pattern, read only with the round-7 fixes on
        pat = (shd.get(W + "val") or "clear").lower()
        col = shd.get(W + "color")
        fg = _hex(col) if col and col.lower() != "auto" else (0, 0, 0)
        if pat == "solid":
            return fg
        m = re.fullmatch(r"pct(\d+)", pat)
        if m:
            a = int(m.group(1)) / 100
            base = rgb or (255, 255, 255)
            return tuple(round(a * f + (1 - a) * b) for f, b in zip(fg, base))  # type: ignore[return-value]
        if pat not in ("clear", "nil"):
            return rgb  # stripes and grids: the fill is the nearest single colour
    return rgb


def _emu(el) -> Optional[int]:
    try:
        return int(el.text.strip()) if el is not None and el.text else None
    except ValueError:
        return None


def _off_page_anchor(anchor, page_w: int, page_h: int) -> bool:
    """Is a DrawingML anchor positioned entirely outside the page (EMU)?"""
    ext = anchor.find(WP + "extent")
    cx = int(ext.get("cx", "0")) if ext is not None else 0
    cy = int(ext.get("cy", "0")) if ext is not None else 0
    x = _emu(anchor.find(f"{WP}positionH/{WP}posOffset"))
    y = _emu(anchor.find(f"{WP}positionV/{WP}posOffset"))
    if x is not None and (x >= page_w or x + cx <= 0):
        return True
    if y is not None and (y >= page_h or y + cy <= 0):
        return True
    return False


def _vml_hidden(shape) -> Optional[str]:
    style = (shape.get("style") or "").replace(" ", "").lower()
    if "visibility:hidden" in style or "display:none" in style:
        return "hidden text box (VML visibility:hidden)"
    for prop in ("margin-left", "margin-top", "left", "top"):
        m = re.search(rf"(?:^|;){prop}:(-?[\d.]+)(pt|in|px|)", style)
        if m:
            v = float(m.group(1)) * {"pt": 1, "in": 72, "px": 0.75, "": 0.75}[m.group(2)]
            if v <= -1000 or v >= 2000:
                return "off-page text box"
    return None


class _Reader:
    def __init__(self, styles: _Styles, page_bg: Optional[tuple], page_w: int, page_h: int,
                 theme: Optional[dict] = None, layout: Optional[Layout] = None):
        self.styles = styles
        self.page_bg = page_bg or (255, 255, 255)
        self.page_w, self.page_h = page_w, page_h
        self.theme = theme if FIXES["theme"] else None
        self.layout = layout if FIXES["drawings"] else None

    def container_hidden(self, el) -> Optional[str]:
        """A text box or shape around el that hides everything in it."""
        p = el.getparent()
        while p is not None:
            if p.tag == WP + "anchor" and _off_page_anchor(p, self.page_w, self.page_h):
                return "off-page text box"
            if p.tag in (V + "shape", V + "rect", V + "textbox"):
                why = _vml_hidden(p)
                if why:
                    return why
            p = p.getparent()
        return None

    def run_technique(self, r, p) -> Optional[str]:
        ppr = p.find(W + "pPr")
        pstyle_el = ppr.find(W + "pStyle") if ppr is not None else None
        pstyle = pstyle_el.get(W + "val") if pstyle_el is not None else self.styles.default_para_style
        rpr = r.find(W + "rPr")
        rstyle_el = rpr.find(W + "rStyle") if rpr is not None else None
        cell = self._cell_style(r) if FIXES["table_style"] else []
        chain = ([rpr] if rpr is not None else []) \
            + (self.styles.rpr.get(rstyle_el.get(W + "val"), []) if rstyle_el is not None else []) \
            + (self.styles.rpr.get(pstyle, []) if pstyle else []) \
            + [x for _, x in cell if x is not None and x.tag == W + "rPr"] \
            + self.styles.default_rpr
        # paragraph mark properties don't style the runs; skip ppr/rPr

        if _on(_prop(chain, "vanish")) or _on(_prop(chain, "specVanish")):
            return "hidden text (Word 'Hidden' font effect)"
        sz = _prop(chain, "sz")
        try:
            if sz is not None and int(sz.get(W + "val", "22")) < TINY_HALF_POINTS:
                return f"tiny font ({int(sz.get(W + 'val')) / 2:g} pt)"
        except ValueError:
            pass
        fg = self.text_colour(chain)
        if fg == "nofill":
            return "text with no fill (Word text effect)"
        if fg is None:
            return None
        bg = self.background(r, chain, ppr, cell, p)
        if isinstance(bg, list):  # behind the text are drawings: three points along its first line
            if sum(1 for b in bg if b is not None and _contrast(fg, b) < LOW_CONTRAST) >= 2:
                return "text coloured like its background"
            return None
        if bg is not None and _contrast(fg, bg) < LOW_CONTRAST:
            return "text coloured like its background"
        return None

    def text_colour(self, chain):
        """The colour Word paints a run in: (r, g, b), None if unknown, or "nofill"."""
        for el in chain:
            tf = el.find(W14 + "textFill") if FIXES["text_fill"] else None
            col = el.find(W + "color")
            if tf is not None:
                for c in tf:
                    t = c.tag.rsplit("}", 1)[-1]
                    if t == "noFill":
                        outline = el.find(W14 + "textOutline")
                        if outline is not None and outline.find(W14 + "noFill") is None and len(outline):
                            return None  # outlined letters: visible, colour unknown
                        return "nofill"
                    if t == "solidFill" and len(c):
                        got = dml_colour(c[0], self.theme or parse_theme(None))
                        return got[0] if got and got[1] >= 0.5 else None
                    return None  # gradient: unknown
                return None
            if col is not None:
                theme = col.get(W + "themeColor")
                val = col.get(W + "val")
                if theme and self.theme is not None:
                    got = word_theme(theme, col.get(W + "themeTint"), col.get(W + "themeShade"), self.theme)
                    if got is not None:
                        return got
                if theme and theme in _THEME and not col.get(W + "themeShade") and not col.get(W + "themeTint"):
                    return _hex(_THEME[theme])
                if val and val.lower() != "auto":
                    return _hex(val)
                return None  # auto: Word picks black or white for contrast
        return (0, 0, 0)

    def _cell_style(self, r) -> list:
        """Table-style properties for the cell holding r, strongest first: [(kind, element), ...]."""
        tc = _ancestor(r, W + "tc")
        if tc is None:
            return []
        tr, tbl = tc.getparent(), _ancestor(tc, W + "tbl")
        if tbl is None or tr is None or tr.tag != W + "tr":
            return []
        tpr = tbl.find(W + "tblPr")
        ts = tpr.find(W + "tblStyle") if tpr is not None else None
        chain = self.styles.table.get(ts.get(W + "val") if ts is not None else self.styles.default_table_style, [])
        if not chain:
            return []
        look = tpr.find(W + "tblLook") if tpr is not None else None
        flags = {"firstRow": True, "lastRow": False, "firstColumn": True, "lastColumn": False,
                 "noHBand": False, "noVBand": True}
        if look is not None:
            v = look.get(W + "val")
            if v and re.fullmatch(r"[0-9A-Fa-f]{4}", v):
                n = int(v, 16)
                flags = {"firstRow": bool(n & 0x20), "lastRow": bool(n & 0x40), "firstColumn": bool(n & 0x80),
                         "lastColumn": bool(n & 0x100), "noHBand": bool(n & 0x200), "noVBand": bool(n & 0x400)}
            for k in flags:
                if look.get(W + k) is not None:
                    flags[k] = _on_attr(look.get(W + k))
        rows = tbl.findall(W + "tr")
        i, n_rows = rows.index(tr), len(rows)
        cells = tr.findall(W + "tc")
        j, n_cols = cells.index(tc), len(cells)
        kinds = []  # weakest first
        hb = i - (1 if flags["firstRow"] else 0)
        vb = j - (1 if flags["firstColumn"] else 0)
        if not flags["noVBand"] and vb >= 0:
            kinds.append("band1Vert" if vb % 2 == 0 else "band2Vert")
        if not flags["noHBand"] and hb >= 0:
            kinds.append("band1Horz" if hb % 2 == 0 else "band2Horz")
        if flags["firstColumn"] and j == 0:
            kinds.append("firstCol")
        if flags["lastColumn"] and j == n_cols - 1:
            kinds.append("lastCol")
        if flags["firstRow"] and i == 0:
            kinds.append("firstRow")
        if flags["lastRow"] and i == n_rows - 1:
            kinds.append("lastRow")
        out = []
        for kind in reversed(kinds):
            for st in chain:
                for sp in st.findall(W + "tblStylePr"):
                    if sp.get(W + "type") == kind:
                        out += [(kind, sp.find(W + "tcPr")), (kind, sp.find(W + "rPr"))]
        for st in chain:
            out += [("whole", st.find(W + "tcPr")), ("whole", st.find(W + "rPr")), ("table", st.find(W + "tblPr"))]
        return [(k, e) for k, e in out if e is not None]

    def background(self, r, chain, ppr, cell=(), p=None):
        """What is behind a run: a colour, None if unknown, or a list of three (from drawings)."""
        hl = _prop(chain, "highlight")
        if hl is not None and hl.get(W + "val") not in (None, "none"):
            return _hex(_HIGHLIGHT.get(hl.get(W + "val"), ""))
        shd = _prop(chain, "shd")
        if shd is not None:
            got = _shd_colour(shd, self.theme)
            if got:
                return got
        if ppr is not None:
            s = _shading(ppr, self.theme)
            if s:
                return s
        if FIXES["style_shading"]:
            ps = ppr.find(W + "pStyle") if ppr is not None else None
            sid = ps.get(W + "val") if ps is not None else self.styles.default_para_style
            for pr in (self.styles.ppr.get(sid, []) if sid else []):
                if pr.find(W + "shd") is not None:
                    s = _shading(pr, self.theme)
                    if s:
                        return s
                    break
        tc = _ancestor(r, W + "tc")
        first = True
        while tc is not None:
            s = _shading(tc.find(W + "tcPr"), self.theme)
            if s:
                return s
            if first and cell:
                for kind, el in cell:
                    if el.tag in (W + "tcPr", W + "tblPr"):
                        s = _shading(el, self.theme)
                        if s:
                            return s
            if FIXES["style_shading"]:
                tbl = _ancestor(tc, W + "tbl")
                s = _shading(tbl.find(W + "tblPr"), self.theme) if tbl is not None else None
                if s:
                    return s
            first = False
            tc = _ancestor(tc, W + "tc")
        if self.layout is not None and p is not None:
            got = self.layout.backgrounds(p)
            if got is not None:
                return got
        return self.page_bg

    def read_part(self, root, label: str, runs: list[HiddenRun]) -> list[str]:
        """Visible paragraphs of one XML part. Hidden runs are appended to `runs`, joined while no
        visible text comes between them (a hidden block spread over several paragraphs is one run)."""
        paragraphs: list[str] = []
        cur: Optional[HiddenRun] = None
        for idx, p in enumerate(root.iter(W + "p"), start=1):
            if _ancestor(p, MC + "Fallback") is not None:
                continue  # the VML copy of a DrawingML text box: same text twice
            boxed = self.container_hidden(p)
            parts: list[str] = []
            for r in p.iter(W + "r"):
                if _ancestor(r, W + "p") is not p:
                    continue  # belongs to a nested text-box paragraph
                if _ancestor(r, W + "del") is not None:
                    continue
                txt = "".join(
                    (t.text or "") if t.tag == W + "t" else ("\t" if t.tag == W + "tab" else "\n")
                    for t in r if t.tag in (W + "t", W + "tab", W + "br", W + "cr")
                )
                if not txt:
                    continue
                tech = boxed or self.run_technique(r, p)
                if tech:
                    if cur is not None and cur.technique == tech:
                        cur.text += ("" if cur.location.endswith(f"paragraph {idx}") else " ") + txt
                    else:
                        if cur is not None:
                            runs.append(cur)
                        cur = HiddenRun(tech, txt, f"{label} paragraph {idx}")
                else:
                    if txt.strip() and cur is not None:
                        runs.append(cur)
                        cur = None
                    parts.append(txt)
            line = "".join(parts).strip()
            if line:
                paragraphs.append(line)
        if cur is not None:
            runs.append(cur)
        return paragraphs


def analyze_docx(data: bytes) -> DocAnalysis:
    """Visible text and hidden runs of a .docx file."""
    from lxml import etree

    result = DocAnalysis(kind="DOCX")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        names = set(z.namelist())
    except (zipfile.BadZipFile, OSError) as exc:
        result.error = f"not a readable .docx: {exc}"
        return result
    if "word/document.xml" not in names:
        result.error = "not a Word document: word/document.xml is missing"
        return result

    def read(name: str) -> Optional[bytes]:
        if name not in names:
            return None
        if z.getinfo(name).file_size > _MAX_XML:
            raise ValueError(f"{name} is too large")
        return z.read(name)

    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    try:
        doc = etree.fromstring(read("word/document.xml"), parser=parser)
        styles = _Styles(read("word/styles.xml"))
    except Exception as exc:
        result.error = f"could not parse the document XML: {exc}"
        return result

    bg_el = doc.find(W + "background")
    page_bg = _hex(bg_el.get(W + "color")) if bg_el is not None else None
    theme = None
    try:
        theme_name = next((n for n in sorted(names) if re.fullmatch(r"word/theme/theme\d*\.xml", n)), None)
        theme = parse_theme(read(theme_name) if theme_name else None)
        if page_bg is None and bg_el is not None and FIXES["theme"]:
            page_bg = word_theme(bg_el.get(W + "themeColor"), bg_el.get(W + "themeTint"), bg_el.get(W + "themeShade"), theme)
    except Exception:
        theme = parse_theme(None)
    pg = doc.find(f".//{W}sectPr/{W}pgSz")
    try:
        page_w = int(pg.get(W + "w", "12240")) * 635 if pg is not None else 12240 * 635  # twips -> EMU
        page_h = int(pg.get(W + "h", "15840")) * 635 if pg is not None else 15840 * 635
    except ValueError:
        page_w, page_h = 12240 * 635, 15840 * 635
    layout = None
    if FIXES["drawings"]:
        try:
            rels = {}
            rel_xml = read("word/_rels/document.xml.rels")
            if rel_xml:
                for rel in etree.fromstring(rel_xml, parser=parser):
                    tgt = (rel.get("Target") or "").lstrip("/")
                    rels[rel.get("Id")] = tgt if tgt.startswith("word/") else "word/" + tgt
            hf = {}
            for n in sorted(names):
                if re.fullmatch(r"word/(header|footer)\d*\.xml", n):
                    hf[n] = etree.fromstring(read(n), parser=parser)
            layout = Layout(doc, hf, rels, styles, theme, page_bg or (255, 255, 255))
            layout.hf_roots = hf
        except Exception as exc:  # a layout we can't estimate: read as before, without drawings
            result.notes.append(f"layout skipped: {type(exc).__name__}")
            layout = None
    reader = _Reader(styles, page_bg, page_w, page_h, theme, layout)

    runs: list[HiddenRun] = []
    sections: list[str] = []
    parts = ["word/document.xml"] + sorted(n for n in names if re.fullmatch(
        r"word/(header|footer)\d*\.xml|word/(footnotes|endnotes)\.xml", n))
    for name in parts:
        try:
            if name == "word/document.xml":
                root = doc
            elif layout is not None and name in getattr(layout, "hf_roots", {}):
                root = layout.hf_roots[name]  # the same tree the layout placed
            else:
                root = etree.fromstring(read(name), parser=parser)
        except Exception as exc:
            result.notes.append(f"skipped {name}: {exc}")
            continue
        label = "body" if name == "word/document.xml" else name.rsplit("/", 1)[-1].removesuffix(".xml")
        paras = reader.read_part(root, label, runs)
        if paras:
            sections.append("\n".join(paras))

    try:
        core = read("docProps/core.xml")
        if core:
            croot = etree.fromstring(core, parser=parser)
            for el in croot:
                tag = el.tag.rsplit("}", 1)[-1]
                if tag in ("title", "subject", "description", "keywords") and el.text and el.text.strip():
                    result.metadata.append((tag, el.text.strip()))
    except Exception:
        pass

    result.visible_text = "\n\n".join(sections).strip()
    result.hidden = merge_runs(runs)
    return result
