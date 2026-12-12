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
  clipped                 glyph centre outside the clipping path (`W n`) in force when it was drawn

Outside the content stream it also reads what PDF tools and agents extract but a
reader may never see:

  annotations             comments, link and widget text. Hidden ones (Hidden or NoView
                          flag, zero size, off the page, OFF layer) are hidden runs; the
                          text of comments and tooltips is checked for instructions
  form fields             values of fields with no widget on any page are hidden runs;
                          values shown in visible fields join the visible text
  bookmarks               outline titles are checked for instructions

A scanned PDF's OCR layer is invisible text drawn over the page image: that is
the text a person sees in the picture, so it is kept, not flagged, when page
images cover at least half the page. When something other than a flat colour is
behind a glyph (an image, a gradient), its colour is not judged.

Limits: a clipping path is tracked as its bounding box, so text hidden by a
non-rectangular clip that still overlaps the box isn't found. Text drawn as
vector outlines or images has no text to check (pages like that get a note).
Annotation appearance streams aren't rendered, and XFA forms aren't read.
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
    clip: Optional[tuple[float, float, float, float]] = None  # device-space box, None: no clip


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
    from pdfminer.utils import apply_matrix_pt

    def _name(x) -> str:
        return x.name if isinstance(x, PSLiteral) else str(x)

    class Device(PDFPageAggregator):
        """Records, for every glyph, the state pdfminer's layout objects leave out."""

        def __init__(self, rsrcmgr):
            super().__init__(rsrcmgr, laparams=None)
            self.interp = None
            self.extra: dict[int, tuple] = {}  # id(LTChar) -> (render, alpha, oc_hidden, clip)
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
                                        bool(it and it.oc_hidden),
                                        it.clip if it else None)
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
            self.clip: Optional[tuple] = None
            self.clip_stack: list = []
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
            child.clip = self.clip
            child.oc_stack = list(self.oc_stack)
            return child

        def do_q(self):
            self.alpha_stack.append(self.fill_alpha)
            self.clip_stack.append(self.clip)
            super().do_q()

        def do_Q(self):
            if self.alpha_stack:
                self.fill_alpha = self.alpha_stack.pop()
            if self.clip_stack:
                self.clip = self.clip_stack.pop()
            super().do_Q()

        def _clip_to_path(self):
            # The clip is the path's bounding box in device space, intersected with the clip in force.
            # A box is never smaller than the real path, so a glyph outside it is certainly clipped away.
            pts = []
            for seg in self.curpath:
                nums = [v for v in seg[1:] if isinstance(v, (int, float))]
                pts += [apply_matrix_pt(self.ctm, (nums[i], nums[i + 1])) for i in range(0, len(nums) - 1, 2)]
            if not pts:
                return
            xs, ys = [p[0] for p in pts], [p[1] for p in pts]
            box = (min(xs), min(ys), max(xs), max(ys))
            if self.clip is not None:
                c = self.clip
                box = (max(box[0], c[0]), max(box[1], c[1]), min(box[2], c[2]), min(box[3], c[3]))
            self.clip = box

        def do_W(self):
            self._clip_to_path()

        def do_W_a(self):
            self._clip_to_path()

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


# ── annotations, form fields, bookmarks ──────────────────────────────────────

_ANNOT_HIDDEN, _ANNOT_NOVIEW = 2, 32
OUTLINE_ONLY_SHAPES = 300  # a page with no text, no image and this many filled shapes: text drawn as paths


def _pdf_text(v) -> Optional[str]:
    from pdfminer.pdftypes import resolve1
    from pdfminer.utils import decode_text

    v = resolve1(v)
    if isinstance(v, bytes):
        v = decode_text(v)
    if isinstance(v, str):
        v = " ".join(v.replace("\r", "\n").split())
        return v or None
    return None


def _field_attr(d, key, depth: int = 0):
    """A form field attribute, inherited from /Parent fields when the widget doesn't set it."""
    from pdfminer.pdftypes import resolve1

    while isinstance(d, dict) and depth < 20:
        if key in d:
            return d.get(key)
        d = resolve1(d.get("Parent"))
        depth += 1
    return None


def _rect(v) -> Optional[tuple[float, float, float, float]]:
    from pdfminer.pdftypes import resolve1

    r = resolve1(v)
    try:
        x0, y0, x1, y1 = (float(resolve1(x)) for x in r)
    except Exception:
        return None
    return (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))


def _overlaps(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def _read_annotations(page, pageno: int, page_box, off_ocgs: set, result: DocAnalysis,
                      runs: list, shown: list, widget_ids: set) -> None:
    from pdfminer.pdftypes import resolve1
    from pdfminer.psparser import PSLiteral

    annots = resolve1(page.annots)
    if not isinstance(annots, list):
        return
    for ref in annots:
        a = resolve1(ref)
        if not isinstance(a, dict):
            continue
        objid = getattr(ref, "objid", None)
        sub = resolve1(a.get("Subtype"))
        sub = sub.name if isinstance(sub, PSLiteral) else str(sub or "")
        if sub == "Popup":
            continue  # shows its parent's /Contents, which is read there
        is_widget = sub == "Widget"
        if is_widget and objid is not None:
            widget_ids.add(objid)
        try:
            flags = int(resolve1(a.get("F")) or 0)
        except (TypeError, ValueError):
            flags = 0
        rect = _rect(a.get("Rect"))
        oc = a.get("OC")
        why = None
        if flags & _ANNOT_HIDDEN:
            why = "Hidden flag"
        elif flags & _ANNOT_NOVIEW:
            why = "NoView flag"
        elif oc is not None and getattr(oc, "objid", None) in off_ocgs:
            why = "on a layer that is OFF"
        elif rect is not None and ((rect[2] - rect[0]) < 1 or (rect[3] - rect[1]) < 1):
            why = "zero size"
        elif rect is not None and not _overlaps(rect, page_box):
            why = "off the page"
        where = f"page {pageno} {sub or 'annotation'}"
        contents = _pdf_text(a.get("Contents"))
        value = _pdf_text(_field_attr(a, "V")) if is_widget else None
        tooltip = _pdf_text(_field_attr(a, "TU")) if is_widget else None
        if why:
            for t in (contents, value, tooltip):
                if t:
                    runs.append(HiddenRun(f"annotation not shown ({why})", t, where))
            continue
        if sub == "FreeText" and contents:
            shown.append(contents)        # drawn on the page
        elif contents:
            result.metadata.append((f"{sub or 'annotation'} comment, page {pageno}", contents))
        if value:
            shown.append(value)           # shown in the field
        if tooltip:
            result.metadata.append((f"form field tooltip, page {pageno}", tooltip))


def _read_orphan_fields(doc, widget_ids: set, runs: list) -> None:
    """Form field values whose field has no widget on any page: in the file, never on screen."""
    from pdfminer.pdftypes import resolve1

    try:
        form = resolve1(doc.catalog.get("AcroForm"))
        fields = resolve1(form.get("Fields")) if isinstance(form, dict) else None
    except Exception:
        return
    seen: set = set()

    def walk(refs, depth=0):
        if not isinstance(refs, list) or depth > 20:
            return False
        any_shown = False
        for ref in refs:
            oid = getattr(ref, "objid", None)
            if oid in seen:
                continue
            seen.add(oid)
            f = resolve1(ref)
            if not isinstance(f, dict):
                continue
            kids = resolve1(f.get("Kids"))
            shown = oid in widget_ids
            if isinstance(kids, list):
                shown = walk(kids, depth + 1) or shown
            v = _pdf_text(f.get("V"))
            if v and not shown:
                name = _pdf_text(f.get("T")) or "unnamed"
                runs.append(HiddenRun("form field with no widget on any page", v, f"form field {name!r}"))
            any_shown = any_shown or shown
        return any_shown

    walk(fields)


def _read_outlines(doc, result: DocAnalysis) -> None:
    try:
        for level, title, *_ in doc.get_outlines():
            t = " ".join(str(title or "").split())
            if t:
                result.metadata.append(("bookmark title", t))
    except Exception:
        return  # no outlines, or a broken outline tree


def _flatten(container, device, glyphs, shapes, order):
    from pdfminer.layout import LTChar, LTCurve, LTFigure, LTImage

    for obj in container:
        order[0] += 1
        if isinstance(obj, LTChar):
            render, alpha, oc, clip = device.extra.get(id(obj), (0, 1.0, False, None))
            gs = getattr(obj, "graphicstate", None)
            color = _rgb(getattr(gs, "ncolor", None)) if gs is not None else (0.0, 0.0, 0.0)
            glyphs.append(_Glyph(obj.get_text(), obj.bbox, obj.height if obj.upright else obj.size,
                                 color, render, alpha, oc, order[0], clip))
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
    if g.clip is not None and not _inside(center, g.clip, pad=1.0):
        return "clipped out of view (clipping path)"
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
    shown_extra: list[str] = []
    widget_ids: set = set()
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
            if not glyphs and img_area == 0 and len(shapes) >= OUTLINE_ONLY_SHAPES:
                result.notes.append(f"page {pageno}: no text, {len(shapes)} filled shapes; "
                                    "any words there are drawn as outlines and can't be checked")
            try:
                raw_box = tuple(float(x) for x in (page.cropbox or page.mediabox))
                _read_annotations(page, pageno, raw_box, off, result, runs, shown_extra, widget_ids)
            except Exception as exc:  # a broken annotation must not lose the page text
                logger.debug("PDF annotations unreadable on page %s: %s", pageno, exc)
    except Exception as exc:
        logger.warning("PDF parse failed: %s", exc)
        result.error = f"could not read PDF content: {exc}"
        return result

    _read_orphan_fields(doc, widget_ids, runs)
    _read_outlines(doc, result)
    if shown_extra:
        visible_pages.append("\n".join(shown_extra))
    result.visible_text = "\n\n".join(p.strip() for p in visible_pages).strip()
    result.hidden = merge_runs(runs)
    return result
