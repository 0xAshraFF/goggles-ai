"""Text in a PDF that a person viewing it would not see.

Walks every page's content stream in drawing order (pdfminer.six, no layout
analysis) and checks each glyph:

  invisible render mode   Tr 3 (neither filled nor stroked) or Tr 7 (clip only)
  transparent             fill alpha (ExtGState /ca) of 0
  colour==background      fill colour within 1.2:1 contrast of what is behind the glyph:
                          the last filled shape drawn under it, or white paper
  tiny font               glyph under 2 pt tall
  off-page                glyph centre outside the page's crop box
  hidden layer            inside an optional-content group that is OFF by default
  covered                 a filled, opaque shape drawn later covers the glyph

A scanned PDF's OCR layer is invisible text drawn over the page image: that is
the text a person sees in the picture, so it is kept, not flagged, when page
images cover at least half the page. When something other than a flat colour is
behind a glyph (an image, a gradient), its colour is not judged.

Limits: clipping paths are not tracked (text clipped away by `W n` is not
found), and annotations and form fields are not read.
"""

from __future__ import annotations

import io
import logging
from dataclasses import dataclass
from typing import Optional

from goggles_ai.detectors.document_hidden_text import DocAnalysis, HiddenRun, merge_runs

logger = logging.getLogger(__name__)

TINY_PT = 2.0
LOW_CONTRAST = 1.2
OCR_IMAGE_COVERAGE = 0.5


def _rgb(color, ncomp: Optional[int] = None) -> Optional[tuple[float, float, float]]:
    """pdfminer colour value (gray, RGB or CMYK numbers, 0-1) to RGB 0-255, or None if unknown."""
    if color is None:
        return None
    if isinstance(color, (int, float)):
        color = (color,)
    if not isinstance(color, (tuple, list)) or not all(isinstance(c, (int, float)) for c in color):
        return None  # pattern or unresolved
    c = [max(0.0, min(1.0, float(x))) for x in color]
    if len(c) == 1:
        return (c[0] * 255,) * 3
    if len(c) == 3:
        return (c[0] * 255, c[1] * 255, c[2] * 255)
    if len(c) == 4:
        k = c[3]
        return tuple(255 * (1 - x) * (1 - k) for x in c[:3])
    return None


def _contrast(a: tuple, b: tuple) -> float:
    from goggles_ai.detectors.css_hidden_text import contrast

    return contrast((*map(round, a), 1.0), (*map(round, b), 1.0))


def _inside(pt: tuple[float, float], bbox: tuple[float, float, float, float], pad: float = 0.0) -> bool:
    return bbox[0] - pad <= pt[0] <= bbox[2] + pad and bbox[1] - pad <= pt[1] <= bbox[3] + pad


@dataclass
class _Glyph:
    text: str
    bbox: tuple[float, float, float, float]
    size: float
    color: Optional[tuple[float, float, float]]
    render: int
    alpha: float
    oc_hidden: bool
    order: int


@dataclass
class _Shape:
    bbox: tuple[float, float, float, float]
    color: Optional[tuple[float, float, float]]  # None: image, gradient or pattern (unknown)
    alpha: float
    order: int
    image: bool = False


def _make_classes():
    """Build the pdfminer subclasses lazily, so importing goggles_ai doesn't need pdfminer."""
    from pdfminer.converter import PDFPageAggregator
    from pdfminer.layout import LTChar
    from pdfminer.pdfinterp import PDFPageInterpreter
    from pdfminer.pdftypes import resolve1
    from pdfminer.psparser import PSLiteral

    def _name(x) -> str:
        return x.name if isinstance(x, PSLiteral) else str(x)

    class Device(PDFPageAggregator):
        """Records, for every glyph, the state pdfminer's layout objects leave out."""

        def __init__(self, rsrcmgr):
            super().__init__(rsrcmgr, laparams=None)
            self.interp = None
            self.extra: dict[int, tuple[int, float, bool]] = {}  # id(LTChar) -> (render, alpha, oc_hidden)
            self.shape_alpha: dict[int, float] = {}
            self.shading = False

        def render_string(self, textstate, seq, ncs, graphicstate):
            self._render = getattr(textstate, "render", 0) or 0
            return super().render_string(textstate, seq, ncs, graphicstate)

        def render_char(self, *args, **kwargs):
            adv = super().render_char(*args, **kwargs)
            item = self.cur_item._objs[-1] if self.cur_item._objs else None
            if isinstance(item, LTChar):
                it = self.interp
                self.extra[id(item)] = (getattr(self, "_render", 0),
                                        it.fill_alpha if it else 1.0,
                                        bool(it and it.oc_hidden))
            return adv

        def paint_path(self, gstate, stroke, fill, evenodd, path):
            n = len(self.cur_item._objs)
            super().paint_path(gstate, stroke, fill, evenodd, path)
            for obj in self.cur_item._objs[n:]:
                self.shape_alpha[id(obj)] = self.interp.fill_alpha if self.interp else 1.0

    class Interpreter(PDFPageInterpreter):
        """Tracks fill alpha (ExtGState /ca), optional-content visibility and shading use."""

        off_ocgs: set = set()

        def __init__(self, rsrcmgr, device, off_ocgs=None):
            super().__init__(rsrcmgr, device)
            self.fill_alpha = 1.0
            self.alpha_stack: list[float] = []
            self.oc_stack: list[bool] = []
            if off_ocgs is not None:
                self.off_ocgs = off_ocgs
            device.interp = self

        @property
        def oc_hidden(self) -> bool:
            return any(self.oc_stack)

        def dup(self):
            child = self.__class__(self.rsrcmgr, self.device, self.off_ocgs)
            child.fill_alpha = self.fill_alpha
            child.oc_stack = list(self.oc_stack)
            return child

        def do_q(self):
            self.alpha_stack.append(self.fill_alpha)
            super().do_q()

        def do_Q(self):
            if self.alpha_stack:
                self.fill_alpha = self.alpha_stack.pop()
            super().do_Q()

        def do_gs(self, name):
            try:
                gs = resolve1(resolve1(self.resources.get("ExtGState", {})).get(_name(name)))
                ca = resolve1(gs.get("ca")) if isinstance(gs, dict) else None
                if isinstance(ca, (int, float)):
                    self.fill_alpha = float(ca)
            except Exception:  # malformed resources: leave the state alone
                pass

        def _oc_is_off(self, ref) -> bool:
            obj = resolve1(ref)
            if not isinstance(obj, dict):
                return False
            if _name(obj.get("Type", "")) == "OCMD":
                ocgs = resolve1(obj.get("OCGs"))
                ocgs = ocgs if isinstance(ocgs, list) else [ocgs]
                ids = [getattr(o, "objid", None) for o in ocgs]
                policy = _name(obj.get("P", "AnyOn"))
                offs = [i in self.off_ocgs for i in ids if i is not None]
                if not offs:
                    return False
                visible = {"AnyOn": not all(offs), "AllOn": not any(offs),
                           "AnyOff": any(offs), "AllOff": all(offs)}.get(policy, not all(offs))
                return not visible
            return getattr(ref, "objid", None) in self.off_ocgs

        def do_BDC(self, tag, props):
            hidden = False
            try:
                if _name(tag) == "OC":
                    ref = props
                    if not isinstance(props, dict):
                        ref = resolve1(self.resources.get("Properties", {})).get(_name(props))
                    hidden = self._oc_is_off(ref)
            except Exception:
                hidden = False
            self.oc_stack.append(hidden)
            super().do_BDC(tag, props)

        def do_BMC(self, tag):
            self.oc_stack.append(False)
            super().do_BMC(tag)

        def do_EMC(self):
            if self.oc_stack:
                self.oc_stack.pop()
            super().do_EMC()

        def do_Do(self, xobjid):
            hidden = False
            try:
                xobj = resolve1(self.xobjmap.get(_name(xobjid)))
                oc = xobj.get("OC") if xobj is not None and hasattr(xobj, "get") else None
                hidden = bool(oc) and self._oc_is_off(oc)
            except Exception:
                hidden = False
            self.oc_stack.append(hidden)
            prev = self.device.interp
            try:
                super().do_Do(xobjid)
            finally:
                self.device.interp = prev
                self.oc_stack.pop()

        def do_sh(self, name):
            self.device.shading = True
            return super().do_sh(name)

        def do_scn(self):
            # A pattern fill (gradient) for shapes: their colour is unknown, like shading.
            if self.graphicstate.ncs is not None and _name(getattr(self.graphicstate.ncs, "name", "")) == "Pattern":
                self.device.shading = True
            return super().do_scn()

    return Device, Interpreter


def _off_ocgs(doc) -> set:
    from pdfminer.pdftypes import resolve1

    try:
        ocp = resolve1(doc.catalog.get("OCProperties"))
        d = resolve1(ocp.get("D")) if isinstance(ocp, dict) else None
        off = resolve1(d.get("OFF")) if isinstance(d, dict) else None
        out = {getattr(o, "objid", None) for o in (off or [])}
        # BaseState /OFF turns every group off except those listed ON
        if isinstance(d, dict) and str(resolve1(d.get("BaseState", ""))).endswith("OFF"):
            on = {getattr(o, "objid", None) for o in (resolve1(d.get("ON")) or [])}
            out |= {getattr(o, "objid", None) for o in (resolve1(ocp.get("OCGs")) or [])} - on
        out.discard(None)
        return out
    except Exception:
        return set()


def _flatten(container, device, glyphs, shapes, order):
    from pdfminer.layout import LTChar, LTCurve, LTFigure, LTImage

    for obj in container:
        order[0] += 1
        if isinstance(obj, LTChar):
            render, alpha, oc = device.extra.get(id(obj), (0, 1.0, False))
            gs = getattr(obj, "graphicstate", None)
            color = _rgb(getattr(gs, "ncolor", None)) if gs is not None else (0.0, 0.0, 0.0)
            glyphs.append(_Glyph(obj.get_text(), obj.bbox, obj.height if obj.upright else obj.size,
                                 color, render, alpha, oc, order[0]))
        elif isinstance(obj, LTImage):
            shapes.append(_Shape(obj.bbox, None, 1.0, order[0], image=True))
        elif isinstance(obj, LTFigure):
            _flatten(obj, device, glyphs, shapes, order)
        elif isinstance(obj, LTCurve) and getattr(obj, "fill", False):
            color = _rgb(getattr(obj, "non_stroking_color", None))
            shapes.append(_Shape(obj.bbox, color, device.shape_alpha.get(id(obj), 1.0), order[0]))


def _area(b) -> float:
    return max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1])


def _technique(g: _Glyph, shapes: list[_Shape], page_box, shading: bool, ocr_page: bool) -> Optional[str]:
    if g.oc_hidden:
        return "hidden layer (optional content OFF)"
    center = ((g.bbox[0] + g.bbox[2]) / 2, (g.bbox[1] + g.bbox[3]) / 2)
    if not _inside(center, page_box):
        return "off-page position"
    if g.render in (3, 7):
        if ocr_page:
            return None  # OCR text layer over a scanned page
        return f"invisible render mode (Tr {g.render})"
    if g.alpha <= 0.05:
        return "transparent fill (alpha 0)"
    if 0 < g.size < TINY_PT:
        return f"tiny font ({g.size:.1f} pt)"
    # covered by an opaque shape drawn later
    for s in shapes:
        if s.order > g.order and s.alpha > 0.95 and not s.image and _inside(center, s.bbox) \
                and _area(s.bbox) >= _area(g.bbox) * 0.5:
            if s.color is not None and g.color is not None and _contrast(s.color, g.color) >= LOW_CONTRAST:
                return "covered by a shape drawn over it"
    # colour against what's behind it
    behind = None
    for s in shapes:
        if s.order < g.order and _inside(center, s.bbox) and (s.image or s.alpha > 0.5):
            behind = s  # later shapes overwrite: the topmost one wins
    if g.color is None:
        return None
    if behind is None:
        if shading:
            return None  # a gradient may be behind it; we can't tell
        bg = (255.0, 255.0, 255.0)
    elif behind.image or behind.color is None:
        return None
    else:
        bg = behind.color
    if _contrast(g.color, bg) < LOW_CONTRAST:
        return "text coloured like its background"
    return None


def _join(glyphs: list[_Glyph]) -> str:
    """Glyphs in drawing order to text, adding spaces and line breaks from their positions."""
    out: list[str] = []
    prev: Optional[_Glyph] = None
    for g in glyphs:
        if prev is not None:
            h = max(prev.size, g.size, 1.0)
            dy = abs((g.bbox[1] + g.bbox[3]) / 2 - (prev.bbox[1] + prev.bbox[3]) / 2)
            if dy > 0.6 * h:
                out.append("\n")
            elif g.bbox[0] - prev.bbox[2] > 0.2 * h and not g.text.isspace() and not prev.text.isspace():
                out.append(" ")
        out.append(g.text)
        prev = g
    return "".join(out)


def analyze_pdf(data: bytes, max_pages: int = 200) -> DocAnalysis:
    """Visible text and hidden runs of a PDF."""
    result = DocAnalysis(kind="PDF")
    try:
        from pdfminer.pdfdocument import PDFDocument
        from pdfminer.pdfinterp import PDFResourceManager
        from pdfminer.pdfpage import PDFPage
        from pdfminer.pdfparser import PDFParser
        from pdfminer.pdftypes import resolve1
    except ImportError:  # pragma: no cover - pdfminer.six is a dependency
        result.error = "PDF support needs pdfminer.six: pip install pdfminer.six"
        return result

    Device, Interpreter = _make_classes()
    try:
        parser = PDFParser(io.BytesIO(data))
        doc = PDFDocument(parser)
    except Exception as exc:
        result.error = f"could not open PDF: {exc}"
        return result

    try:
        info = doc.info[0] if doc.info else {}
        for key in ("Title", "Subject", "Keywords", "Author", "Creator"):
            v = resolve1(info.get(key))
            if isinstance(v, bytes):
                from pdfminer.utils import decode_text

                v = decode_text(v)
            if isinstance(v, str) and v.strip():
                result.metadata.append((key, v.strip()))
    except Exception:
        pass

    off = _off_ocgs(doc)
    rsrc = PDFResourceManager()
    visible_pages: list[str] = []
    runs: list[HiddenRun] = []
    try:
        for pageno, page in enumerate(PDFPage.create_pages(doc), start=1):
            if pageno > max_pages:
                result.notes.append(f"stopped after {max_pages} pages")
                break
            device = Device(rsrc)
            interp = Interpreter(rsrc, device, off)
            interp.process_page(page)
            layout = device.get_result()
            glyphs: list[_Glyph] = []
            shapes: list[_Shape] = []
            _flatten(layout, device, glyphs, shapes, [0])
            box = tuple(page.cropbox or page.mediabox or layout.bbox)
            page_area = _area(box) or 1.0
            img_area = sum(_area(s.bbox) for s in shapes if s.image)
            ocr_page = img_area / page_area >= OCR_IMAGE_COVERAGE
            if ocr_page and any(g.render in (3, 7) for g in glyphs):
                result.notes.append(f"page {pageno}: OCR text layer over a scanned image kept")

            visible: list[_Glyph] = []
            current: list[_Glyph] = []
            current_tech: Optional[str] = None

            def flush():
                nonlocal current, current_tech
                if current:
                    runs.append(HiddenRun(current_tech or "", _join(current), f"page {pageno}"))
                current, current_tech = [], None

            for g in glyphs:
                tech = _technique(g, shapes, box, device.shading, ocr_page)
                if tech is None:
                    if not g.text.isspace():
                        flush()
                    visible.append(g)
                    continue
                if tech != current_tech:
                    flush()
                    current_tech = tech
                current.append(g)
            flush()
            visible_pages.append(_join(visible))
    except Exception as exc:
        logger.warning("PDF parse failed: %s", exc)
        result.error = f"could not read PDF content: {exc}"
        return result

    result.visible_text = "\n\n".join(p.strip() for p in visible_pages).strip()
    result.hidden = merge_runs(runs)
    return result
