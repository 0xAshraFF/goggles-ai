"""Text in a PDF that a person viewing it would not see.

Walks every page's content stream in drawing order (pdfminer.six, no layout
analysis) and checks each glyph:

  invisible render mode   Tr 3 (neither filled nor stroked) or Tr 7 (clip only)
  transparent             fill alpha (ExtGState /ca) of 0
  no ink                  a Separation/DeviceN colourant named /None, which paints nothing
  colour==background      the glyph's colour neither contrasts (1.2:1 luminance) nor differs
                          (CIE76 delta E 20) from what is painted behind it: the topmost
                          filled area under the glyph's centre, or white paper. Stroked text
                          (Tr 1, 2) is judged by its stroke colour as well
  tiny font               glyph under 2 pt tall
  off-page                glyph centre outside the page's crop box
  hidden layer            inside an optional-content group that is OFF by default
  covered                 an opaque, normally blended filled area drawn later covers the glyph
  clipped                 glyph centre outside the clipping path (`W n`) in force when it was drawn

Colours are read in their own colour space (pdf_color: Separation and DeviceN tint
transforms, Indexed palettes, Lab, ICC). Filled areas are taken as drawn: each path's
subpaths with its fill rule (so a frame's hole stays a hole), clipped by the clip in
force. Anything whose colour can't be known (an image, a shading, a pattern, a
non-Normal blend mode or a soft mask) leaves the glyph's colour unjudged.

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
images cover at least half the page.

Limits: a clipping path is tracked as its bounding box, so text hidden by a
non-rectangular clip that still overlaps the box isn't found. Curves are taken
by their control points. Text drawn as vector outlines or images has no text to
check (pages like that get a note). Annotation appearance streams aren't
rendered, and XFA forms aren't read.
"""

from __future__ import annotations

import io
import logging
import math
from dataclasses import dataclass
from typing import Optional

from goggles_ai.detectors import pdf_color
from goggles_ai.detectors.document_hidden_text import DocAnalysis, HiddenRun, merge_runs

logger = logging.getLogger(__name__)

TINY_PT = 2.0
LOW_CONTRAST = 1.2          # luminance contrast below this, and
SAME_COLOUR_DE = 20.0       # colour difference (CIE76) below this: the text looks like its background
OCR_IMAGE_COVERAGE = 0.5
COVER_INSET = 0.25          # a cover must hold the glyph's centre and the corners of its box inset by this much
BG_POINTS_HIDDEN = 3        # of the 5 sample points (centre, inset corners), how many must match for "like background"

# Round-6 corrections, each switchable so its effect can be measured (eval/realdocs/attribute.py).
# All on in normal use.
FIXES = {
    "page_box": True,       # compare glyphs with the crop box in the same (rotated, shifted) device space
    "colour_spaces": True,  # read Separation/DeviceN/Indexed/Lab/ICC colours properly, not as gray/RGB/CMYK numbers
    "hue": True,            # equal brightness but clearly different colours (red on blue) is visible
    "geometry": True,       # filled areas as drawn: subpaths with fill rule, clip applied, wide strokes, shading area
    "stroke_text": True,    # stroked text (Tr 1, 2, 5, 6) is judged by its stroke colour too
    "overprint": True,      # a hidden glyph with a visible copy of the same character on the same spot is shown
    "blend": True,          # transparency: blend modes, soft masks and group opacity; such an area neither
                            # hides text nor sets its background, and a group's opacity applies to its content
}


def _rgb(color, ncomp: Optional[int] = None) -> Optional[tuple[float, float, float]]:
    """Round-5 reading: colour numbers by count (gray, RGB, CMYK), whatever the colour space."""
    if color is None:
        return None
    if isinstance(color, (int, float)):
        color = (color,)
    if not isinstance(color, (tuple, list)) or not all(isinstance(c, (int, float)) for c in color):
        return None  # pattern or unresolved
    return pdf_color._device([float(x) for x in color])


def _colour(spec, values):
    if not FIXES["colour_spaces"]:
        return _rgb(values)
    if values is None:
        return None
    if isinstance(values, (int, float)):
        values = (values,)
    if not isinstance(values, (tuple, list)) or not all(isinstance(c, (int, float)) for c in values):
        return None  # pattern name or unresolved
    return pdf_color.to_rgb(spec, values)


def _contrast(a: tuple, b: tuple) -> float:
    from goggles_ai.detectors.css_hidden_text import contrast

    return contrast((*map(round, a), 1.0), (*map(round, b), 1.0))


def _distinct(a: tuple, b: tuple) -> bool:
    """Would a reader see colour a against colour b?"""
    if _contrast(a, b) >= LOW_CONTRAST:
        return True
    return FIXES["hue"] and pdf_color.delta_e(a, b) >= SAME_COLOUR_DE


def _inside(pt: tuple[float, float], bbox: tuple[float, float, float, float], pad: float = 0.0) -> bool:
    return bbox[0] - pad <= pt[0] <= bbox[2] + pad and bbox[1] - pad <= pt[1] <= bbox[3] + pad


def _intersect(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return (max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3]))


@dataclass
class _Glyph:
    text: str
    bbox: tuple[float, float, float, float]
    size: float
    color: object                 # fill: RGB, pdf_color.NO_INK, or None (unknown)
    render: int
    alpha: float
    oc_hidden: bool
    order: int
    clip: Optional[tuple[float, float, float, float]] = None  # device-space box, None: no clip
    scolor: object = None         # stroke colour, same forms


@dataclass
class _Shape:
    bbox: tuple[float, float, float, float]       # painted area's box (path box, clipped)
    color: Optional[tuple[float, float, float]]  # None: image, shading, pattern, blend: unknown
    alpha: float
    order: int
    image: bool = False
    polys: Optional[list] = None   # subpaths as point lists (device space); None: the box is the area
    evenodd: bool = False
    clip: Optional[tuple] = None
    lines: Optional[list] = None   # stroked line: segments, painted within half_width of them
    half_width: float = 0.0
    cap: int = 0                   # line cap: 0 butt, 1 round, 2 projecting square
    covers: bool = True            # Normal blend, no soft mask: can hide what is under it

    def contains(self, pt) -> bool:
        if not _inside(pt, self.bbox):
            return False
        if self.clip is not None and not _inside(pt, self.clip):
            return False
        if self.lines is not None:
            return any(_on_stroke(pt, a, b, self.half_width, self.cap) for a, b in self.lines)
        if self.polys is None:
            return True
        return _in_path(pt, self.polys, self.evenodd)


def _seg_dist(p, a, b) -> float:
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    L = dx * dx + dy * dy
    t = 0.0 if L == 0 else max(0.0, min(1.0, ((p[0] - ax) * dx + (p[1] - ay) * dy) / L))
    return math.hypot(p[0] - ax - t * dx, p[1] - ay - t * dy)


def _on_stroke(p, a, b, hw: float, cap: int) -> bool:
    """Whether p is painted by stroking segment a-b with half-width hw. A butt cap (the default) stops at
    the ends; a round cap adds a half-disc, a projecting cap a half-square."""
    if cap == 1:
        return _seg_dist(p, a, b) <= hw
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    L = math.hypot(dx, dy)
    if L == 0:
        return cap == 2 and abs(p[0] - ax) <= hw and abs(p[1] - ay) <= hw
    ux, uy = dx / L, dy / L
    along = (p[0] - ax) * ux + (p[1] - ay) * uy
    across = abs(-(p[0] - ax) * uy + (p[1] - ay) * ux)
    ext = hw if cap == 2 else 0.0
    return -ext <= along <= L + ext and across <= hw


def _in_path(pt, polys, evenodd: bool) -> bool:
    """Point in a filled path (subpaths closed), by the nonzero or even-odd rule."""
    x, y = pt
    wind = 0
    crossings = 0
    for poly in polys:
        n = len(poly)
        if n < 3:
            continue
        for i in range(n):
            (x0, y0), (x1, y1) = poly[i], poly[(i + 1) % n]
            if (y0 <= y) != (y1 <= y):
                xi = x0 + (y - y0) * (x1 - x0) / (y1 - y0)
                if xi > x:
                    crossings += 1
                    wind += 1 if y1 > y0 else -1
    return crossings % 2 == 1 if evenodd else wind != 0


def _make_classes():
    """Build the pdfminer subclasses lazily, so importing goggles_ai doesn't need pdfminer."""
    from pdfminer.converter import PDFPageAggregator
    from pdfminer.layout import LTChar, LTComponent, LTImage
    from pdfminer.pdfinterp import PDFPageInterpreter
    from pdfminer.pdftypes import resolve1
    from pdfminer.psparser import PSLiteral
    from pdfminer.utils import apply_matrix_pt

    def _name(x) -> str:
        return x.name if isinstance(x, PSLiteral) else str(x)

    class Mark(LTComponent):
        """A painted area, kept in drawing order alongside the glyphs."""

        def __init__(self, shape: _Shape, legacy: list):
            super().__init__(shape.bbox)
            self.shape = shape
            self.legacy = legacy     # round-5 view of the same path: one box per subpath, unclipped

    class Device(PDFPageAggregator):
        """Records, for every glyph and painted area, the state pdfminer's layout objects leave out."""

        def __init__(self, rsrcmgr):
            super().__init__(rsrcmgr, laparams=None)
            self.interp = None
            self.extra: dict[int, tuple] = {}  # id(LTChar) -> (render, alpha, oc_hidden, clip, fill, stroke)
            self.image_clip: dict[int, Optional[tuple]] = {}
            self.shading = False
            self.groups: list[tuple[float, bool]] = []  # enclosing transparency groups: (opacity, plain)

        def group_alpha(self) -> float:
            a = 1.0
            if FIXES["blend"]:
                for g, _ in self.groups:
                    a *= g
            return a

        def group_plain(self) -> bool:
            return not FIXES["blend"] or all(p for _, p in self.groups)

        def render_string(self, textstate, seq, ncs, graphicstate):
            self._render = getattr(textstate, "render", 0) or 0
            return super().render_string(textstate, seq, ncs, graphicstate)

        def render_char(self, *args, **kwargs):
            adv = super().render_char(*args, **kwargs)
            item = self.cur_item._objs[-1] if self.cur_item._objs else None
            if isinstance(item, LTChar):
                it = self.interp
                gs = getattr(item, "graphicstate", None)
                fill = _colour(it.nspec if it else None, getattr(gs, "ncolor", None)) if gs is not None else (0.0,) * 3
                stroke = _colour(it.sspec if it else None, getattr(gs, "scolor", None)) if gs is not None else None
                self.extra[id(item)] = (getattr(self, "_render", 0),
                                        (it.fill_alpha if it else 1.0) * self.group_alpha(),
                                        bool(it and it.oc_hidden),
                                        it.clip if it else None,
                                        fill, stroke)
            return adv

        def render_image(self, name, stream):
            n = len(self.cur_item._objs)
            super().render_image(name, stream)
            for obj in self.cur_item._objs[n:]:
                if isinstance(obj, LTImage):
                    self.image_clip[id(obj)] = self.interp.clip if self.interp else None

        def paint_path(self, gstate, stroke, fill, evenodd, path):
            # pdfminer calls paint_path again for each subpath of a multi-subpath path: the whole path is
            # recorded once, here, so a frame's hole stays a hole
            if getattr(self, "_in_path", False):
                return super().paint_path(gstate, stroke, fill, evenodd, path)
            try:
                self._mark_path(gstate, stroke, fill, evenodd, path)
            except Exception:  # an odd path must not lose the page
                logger.debug("PDF path not recorded", exc_info=True)
            self._in_path = True
            try:
                super().paint_path(gstate, stroke, fill, evenodd, path)
            finally:
                self._in_path = False

        def _mark_path(self, gstate, stroke, fill, evenodd, path):
            it = self.interp
            subpaths: list[list] = []
            for seg in path:
                op = seg[0]
                nums = [float(v) for v in seg[1:] if isinstance(v, (int, float))]
                pts = [apply_matrix_pt(self.ctm, (nums[i], nums[i + 1])) for i in range(0, len(nums) - 1, 2)]
                if op == "m" or not subpaths:
                    subpaths.append([])
                subpaths[-1].extend(pts)
            subpaths = [s for s in subpaths if s]
            if not subpaths:
                return
            xs = [p[0] for s in subpaths for p in s]
            ys = [p[1] for s in subpaths for p in s]
            box = (min(xs), min(ys), max(xs), max(ys))
            alpha = (it.fill_alpha if it else 1.0) * self.group_alpha()
            plain = (not it or (it.blend in ("Normal", "Compatible") and not it.smask)) and self.group_plain()
            legacy = []
            if fill:
                legacy_col = _colour(it.nspec if it else None, getattr(gstate, "ncolor", None))
                legacy_col = None if legacy_col == pdf_color.NO_INK else legacy_col
                for s in subpaths:
                    lx, ly = [p[0] for p in s], [p[1] for p in s]
                    legacy.append(_Shape((min(lx), min(ly), max(lx), max(ly)), legacy_col, alpha, 0))
            shape = None
            if fill:
                col = _colour(it.nspec if it else None, getattr(gstate, "ncolor", None))
                if col == pdf_color.NO_INK:
                    col = "skip"
                elif FIXES["blend"] and not plain:
                    col = None
                if col != "skip":
                    clip = it.clip if it else None
                    shape = _Shape(_intersect(box, clip), col, alpha, 0, polys=subpaths, evenodd=evenodd,
                                   clip=clip, covers=plain or not FIXES["blend"])
            elif stroke:
                a, b, c, d = self.ctm[:4]
                scale = math.sqrt(abs(a * d - b * c)) or 1.0
                hw = max(float(getattr(gstate, "linewidth", 1.0) or 0.0), 0.0) * scale / 2
                col = _colour(it.sspec if it else None, getattr(gstate, "scolor", None))
                if hw > 0 and col != pdf_color.NO_INK:
                    if FIXES["blend"] and not plain:
                        col = None
                    segs = [(s[i], s[i + 1]) for s in subpaths for i in range(len(s) - 1)]
                    clip = it.clip if it else None
                    pad = (box[0] - hw, box[1] - hw, box[2] + hw, box[3] + hw)
                    try:
                        cap = int(getattr(gstate, "linecap", 0) or 0)
                    except (TypeError, ValueError):
                        cap = 0
                    shape = _Shape(_intersect(pad, clip), col, (it.stroke_alpha if it else 1.0) * self.group_alpha(), 0,
                                   lines=segs, half_width=hw, cap=cap, clip=clip, covers=plain or not FIXES["blend"])
            if shape is not None or legacy:
                self.cur_item.add(Mark(shape or _Shape(box, None, 0.0, 0, polys=[]), legacy))

        def mark_shading(self, box):
            shape = _Shape(box, None, 1.0, 0, covers=False)
            self.cur_item.add(Mark(shape, []))

    class Interpreter(PDFPageInterpreter):
        """Tracks fill alpha, colour spaces, blend mode, soft mask, clip and optional-content visibility."""

        off_ocgs: set = set()
        page_box: Optional[tuple] = None

        def __init__(self, rsrcmgr, device, off_ocgs=None):
            super().__init__(rsrcmgr, device)
            self.fill_alpha = 1.0
            self.stroke_alpha = 1.0
            self.blend = "Normal"
            self.smask = False
            self.nspec = "DeviceGray"
            self.sspec = "DeviceGray"
            self.state_stack: list = []
            self.clip: Optional[tuple] = None
            self.oc_stack: list[bool] = []
            if off_ocgs is not None:
                self.off_ocgs = off_ocgs
            device.interp = self

        @property
        def oc_hidden(self) -> bool:
            return any(self.oc_stack)

        def init_state(self, ctm):
            super().init_state(ctm)
            self.nspec = self.sspec = "DeviceGray"   # pdfminer resets the colour state here too

        def dup(self):
            child = self.__class__(self.rsrcmgr, self.device, self.off_ocgs)
            child.fill_alpha, child.stroke_alpha = self.fill_alpha, self.stroke_alpha
            child.blend, child.smask = self.blend, self.smask
            child.clip = self.clip
            child.page_box = self.page_box
            child.oc_stack = list(self.oc_stack)
            return child

        def do_q(self):
            self.state_stack.append((self.fill_alpha, self.stroke_alpha, self.blend, self.smask, self.clip,
                                     self.nspec, self.sspec))
            super().do_q()

        def do_Q(self):
            if self.state_stack:
                (self.fill_alpha, self.stroke_alpha, self.blend, self.smask, self.clip,
                 self.nspec, self.sspec) = self.state_stack.pop()
            super().do_Q()

        def _spec(self, name):
            n = _name(name)
            try:
                cs = resolve1(resolve1(self.resources.get("ColorSpace", {}) or {}).get(n))
            except Exception:
                cs = None
            return cs if cs is not None else n

        def do_w(self, linewidth):
            super().do_w(linewidth)
            if FIXES["geometry"]:
                # pdfminer scales the width by the CTM in force at "w"; keep it in user space, as the spec
                # does, so it's scaled once, by the CTM in force when the path is stroked
                try:
                    self.graphicstate.linewidth = float(linewidth)
                except (TypeError, ValueError):
                    pass

        def do_cs(self, name):
            self.nspec = self._spec(name)
            super().do_cs(name)
            self._initial("ncolor", self.nspec)

        def do_CS(self, name):
            self.sspec = self._spec(name)
            super().do_CS(name)
            self._initial("scolor", self.sspec)

        def _initial(self, attr, spec):
            # Setting a colour space also sets its initial colour (PDF 32000-1 §8.6.8): full tint for
            # Separation and DeviceN, black otherwise. pdfminer keeps the previous colour instead.
            if not FIXES["colour_spaces"]:
                return
            n = pdf_color.components(spec)
            if not n:
                return
            fam = _name(spec[0]) if isinstance(spec, list) and spec else _name(spec)
            if fam in ("Separation", "DeviceN"):
                setattr(self.graphicstate, attr, (1.0,) * n if n > 1 else 1.0)
            elif fam == "DeviceCMYK" or (fam == "ICCBased" and n == 4):
                setattr(self.graphicstate, attr, (0.0, 0.0, 0.0, 1.0))
            else:
                setattr(self.graphicstate, attr, (0.0,) * n if n > 1 else 0.0)

        def _operands(self, spec):
            n = pdf_color.components(spec)
            vals = self.argstack[-n:] if n else []
            if n and len(vals) == n and all(isinstance(v, (int, float)) for v in vals):
                return tuple(float(v) for v in vals) if n > 1 else float(vals[0])
            return None

        def do_sc(self):
            vals = self._operands(self.nspec)
            super().do_sc()
            if vals is not None and FIXES["colour_spaces"]:
                self.graphicstate.ncolor = vals   # pdfminer drops colours that aren't 1, 3 or 4 values

        def do_SC(self):
            vals = self._operands(self.sspec)
            super().do_SC()
            if vals is not None and FIXES["colour_spaces"]:
                self.graphicstate.scolor = vals

        def do_SCN(self):
            vals = self._operands(self.sspec)
            super().do_SCN()
            if vals is not None and FIXES["colour_spaces"]:
                self.graphicstate.scolor = vals

        def do_g(self, gray):
            self.nspec = "DeviceGray"
            return super().do_g(gray)

        def do_G(self, gray):
            self.sspec = "DeviceGray"
            return super().do_G(gray)

        def do_rg(self, r, g, b):
            self.nspec = "DeviceRGB"
            return super().do_rg(r, g, b)

        def do_RG(self, r, g, b):
            self.sspec = "DeviceRGB"
            return super().do_RG(r, g, b)

        def do_k(self, c, m, y, k):
            self.nspec = "DeviceCMYK"
            return super().do_k(c, m, y, k)

        def do_K(self, c, m, y, k):
            self.sspec = "DeviceCMYK"
            return super().do_K(c, m, y, k)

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
            self.clip = _intersect((min(xs), min(ys), max(xs), max(ys)), self.clip)

        def do_W(self):
            self._clip_to_path()

        def do_W_a(self):
            self._clip_to_path()

        def do_gs(self, name):
            try:
                gs = resolve1(resolve1(self.resources.get("ExtGState", {})).get(_name(name)))
                if not isinstance(gs, dict):
                    return
                ca = resolve1(gs.get("ca"))
                if isinstance(ca, (int, float)):
                    self.fill_alpha = float(ca)
                CA = resolve1(gs.get("CA"))
                if isinstance(CA, (int, float)):
                    self.stroke_alpha = float(CA)
                if "BM" in gs:
                    bm = resolve1(gs.get("BM"))
                    bm = resolve1(bm[0]) if isinstance(bm, list) and bm else bm
                    self.blend = _name(bm)
                if "SMask" in gs:
                    self.smask = _name(resolve1(gs.get("SMask"))) != "None"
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
            # A transparency group is composited as a whole with the opacity, blend mode and soft mask in
            # force where it is drawn, whatever its own content sets
            group = False
            try:
                grp = resolve1(xobj.get("Group")) if xobj is not None and hasattr(xobj, "get") else None
                group = isinstance(grp, dict) and _name(resolve1(grp.get("S", ""))) == "Transparency"
            except Exception:
                group = False
            if group:
                self.device.groups.append((self.fill_alpha,
                                           self.blend in ("Normal", "Compatible") and not self.smask))
            try:
                super().do_Do(xobjid)
            finally:
                if group:
                    self.device.groups.pop()
                self.device.interp = prev
                self.oc_stack.pop()

        def do_sh(self, name):
            self.device.shading = True
            # a shading paints the whole clip region (the page when nothing is clipped): colour unknown
            self.device.mark_shading(self.clip or self.page_box or (-1e9, -1e9, 1e9, 1e9))
            return super().do_sh(name)

        def do_scn(self):
            # A pattern fill (gradient) for shapes: their colour is unknown, like shading.
            if self.graphicstate.ncs is not None and _name(getattr(self.graphicstate.ncs, "name", "")) == "Pattern":
                self.device.shading = True
            vals = self._operands(self.nspec)
            super().do_scn()
            if vals is not None and FIXES["colour_spaces"]:
                self.graphicstate.ncolor = vals

    return Device, Interpreter, Mark


def _page_ctm(page):
    """The transform pdfminer applies to a page (rotation, and the media box moved to the origin)."""
    (x0, y0, x1, y1) = page.mediabox
    if page.rotate == 90:
        return (0, -1, 1, 0, -y0, x1)
    if page.rotate == 180:
        return (-1, 0, 0, -1, x1, y1)
    if page.rotate == 270:
        return (0, 1, -1, 0, y1, -x0)
    return (1, 0, 0, 1, -x0, -y0)


def _device_box(page) -> tuple[float, float, float, float]:
    from pdfminer.utils import apply_matrix_pt

    raw = tuple(float(v) for v in (page.cropbox or page.mediabox))
    if not FIXES["page_box"]:
        return raw
    m = _page_ctm(page)
    pts = [apply_matrix_pt(m, (raw[i], raw[j])) for i, j in ((0, 1), (0, 3), (2, 1), (2, 3))]
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    return (min(xs), min(ys), max(xs), max(ys))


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




def _flatten(container, device, glyphs, shapes, order, Mark=None):
    from pdfminer.layout import LTChar, LTFigure, LTImage

    for obj in container:
        order[0] += 1
        if isinstance(obj, LTChar):
            render, alpha, oc, clip, fill, stroke = device.extra.get(id(obj), (0, 1.0, False, None, (0.0,) * 3, None))
            glyphs.append(_Glyph(obj.get_text(), obj.bbox, obj.height if obj.upright else obj.size,
                                 fill, render, alpha, oc, order[0], clip, stroke))
        elif isinstance(obj, LTImage):
            clip = device.image_clip.get(id(obj)) if FIXES["geometry"] else None
            shapes.append(_Shape(_intersect(obj.bbox, clip), None, 1.0, order[0], image=True, clip=clip))
        elif isinstance(obj, LTFigure):
            _flatten(obj, device, glyphs, shapes, order, Mark)
        elif Mark is not None and isinstance(obj, Mark):
            if FIXES["geometry"]:
                s = obj.shape
                if s.polys == [] and s.lines is None:
                    continue
                s.order = order[0]
                shapes.append(s)
            else:
                for s in obj.legacy:
                    s.order = order[0]
                    shapes.append(s)


def _area(b) -> float:
    return max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1])


def _points(g: _Glyph, center) -> list:
    x0, y0, x1, y1 = g.bbox
    dx, dy = (x1 - x0) * COVER_INSET, (y1 - y0) * COVER_INSET
    return [center, (x0 + dx, y0 + dy), (x1 - dx, y0 + dy), (x0 + dx, y1 - dy), (x1 - dx, y1 - dy)]


def _covers(s: _Shape, g: _Glyph, center) -> bool:
    if not FIXES["geometry"]:
        return _inside(center, s.bbox) and _area(s.bbox) >= _area(g.bbox) * 0.5
    return all(s.contains(p) for p in _points(g, center))


def _background(shapes: list[_Shape], g: _Glyph, pt):
    """The colour under pt when the glyph is drawn: paper, then every area painted there before it, translucent
    ones blended in. None when unknown (an image, shading, pattern or blend that matters at that point)."""
    bg = (255.0, 255.0, 255.0)
    for s in shapes:
        if s.order >= g.order or s.alpha <= 0.02 or not s.contains(pt):
            continue
        if s.image or s.color is None:
            if s.alpha > 0.5:
                bg = None
            continue
        a = min(1.0, s.alpha)
        if bg is None:
            if a > 0.95:
                bg = s.color
            continue
        bg = tuple(b * (1 - a) + c * a for b, c in zip(bg, s.color))
    return bg


class _ShapeIndex:
    """Shapes bucketed on a grid, so a glyph is only tested against shapes whose box meets its own. Every
    test in _technique needs a shape to hold a point inside the glyph's box, so this changes no verdict."""

    CELL = 36.0
    BIG = 400              # a shape spanning more cells than this is checked for every glyph

    def __init__(self, shapes: list[_Shape]):
        self.grid: dict[tuple[int, int], list[int]] = {}
        self.big: list[int] = []
        self.shapes = shapes
        for i, sh in enumerate(shapes):
            x0, y0, x1, y1 = self._cells(sh.bbox)
            if (x1 - x0 + 1) * (y1 - y0 + 1) > self.BIG:
                self.big.append(i)
                continue
            for cx in range(x0, x1 + 1):
                for cy in range(y0, y1 + 1):
                    self.grid.setdefault((cx, cy), []).append(i)

    def _cells(self, b):
        c = self.CELL
        return (math.floor(max(b[0], -1e6) / c), math.floor(max(b[1], -1e6) / c),
                math.floor(min(b[2], 1e6) / c), math.floor(min(b[3], 1e6) / c))

    def near(self, bbox) -> list[_Shape]:
        x0, y0, x1, y1 = self._cells(bbox)
        found = set(self.big)
        for cx in range(x0, x1 + 1):
            for cy in range(y0, y1 + 1):
                found.update(self.grid.get((cx, cy), ()))
        return [self.shapes[i] for i in sorted(found)]


def _overprinted(glyphs: list[_Glyph], techs: list) -> set[int]:
    """Indexes of hidden glyphs that a visible glyph of the same character overprints on the same spot.

    Layout programs draw text more than once: a white halo stroked under the letters, a line cut into
    clipped slices, an older layer under a newer one. Where the same character is visible at the same
    place, the reader sees it, so the hidden copy holds nothing the reader doesn't."""
    def cell(x, y):
        return (round(x / 2), round(y / 2))

    seen: dict[tuple, list] = {}
    for g, t in zip(glyphs, techs):
        if t is None and not g.text.isspace():
            cx, cy = (g.bbox[0] + g.bbox[2]) / 2, (g.bbox[1] + g.bbox[3]) / 2
            seen.setdefault(cell(cx, cy), []).append((g.text, cx, cy))
    out = set()
    for i, (g, t) in enumerate(zip(glyphs, techs)):
        if t is None or g.text.isspace():
            continue
        cx, cy = (g.bbox[0] + g.bbox[2]) / 2, (g.bbox[1] + g.bbox[3]) / 2
        tol = max(1.0, 0.2 * g.size)
        cx0, cy0 = cell(cx, cy)
        reach = int(tol / 2) + 1
        if any(txt == g.text and abs(x - cx) <= tol and abs(y - cy) <= tol
               for dx in range(-reach, reach + 1) for dy in range(-reach, reach + 1)
               for txt, x, y in seen.get((cx0 + dx, cy0 + dy), ())):
            out.add(i)
    return out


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
    # the colours a reader sees for this glyph: fill, stroke, or both
    if FIXES["stroke_text"] and g.render in (1, 5):
        inks = [g.scolor]
    elif FIXES["stroke_text"] and g.render in (2, 6):
        inks = [g.color, g.scolor]
    else:
        inks = [g.color]
    if any(c is None for c in inks):
        return None  # a pattern or unreadable colour: not judged
    if all(c == pdf_color.NO_INK for c in inks):
        return "no ink (colourant /None)"
    inks = [c for c in inks if c != pdf_color.NO_INK]
    # covered by an opaque shape drawn later
    for s in shapes:
        if s.order > g.order and s.alpha > 0.95 and not s.image and s.covers and s.color is not None \
                and _covers(s, g, center):
            if all(_distinct(s.color, c) for c in inks):
                return "covered by a shape drawn over it"
    # colour against what's behind it
    if not FIXES["geometry"]:      # round-5 rule: the topmost shape under the glyph's centre
        behind = None
        for s in shapes:
            if s.order < g.order and _inside(center, s.bbox) and (s.image or s.alpha > 0.5):
                behind = s
        if behind is None:
            if shading:
                return None  # a gradient may be behind it; we can't tell
            bg = (255.0, 255.0, 255.0)
        elif behind.image or behind.color is None:
            return None
        else:
            bg = behind.color
        return None if any(_distinct(c, bg) for c in inks) else "text coloured like its background"
    # the glyph's centre and inset corners: a band, gradient strip or hairline under one point doesn't decide
    same = 0
    for pt in _points(g, center):
        bg = _background(shapes, g, pt)
        if bg is not None and not any(_distinct(c, bg) for c in inks):
            same += 1
    return "text coloured like its background" if same >= BG_POINTS_HIDDEN else None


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

    Device, Interpreter, Mark = _make_classes()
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
            box = _device_box(page)
            device = Device(rsrc)
            interp = Interpreter(rsrc, device, off)
            interp.page_box = box
            interp.process_page(page)
            layout = device.get_result()
            glyphs: list[_Glyph] = []
            shapes: list[_Shape] = []
            _flatten(layout, device, glyphs, shapes, [0], Mark)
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

            index = _ShapeIndex(shapes)
            techs = [_technique(g, index.near(g.bbox), box, device.shading, ocr_page) for g in glyphs]
            shown = _overprinted(glyphs, techs) if FIXES["overprint"] else set()
            for i, (g, tech) in enumerate(zip(glyphs, techs)):
                if i in shown:          # a visible copy of this glyph is drawn on the same spot
                    flush()
                    continue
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
            n_filled = sum(len(s.polys or [0]) for s in shapes if not s.image and s.lines is None)
            if not glyphs and img_area == 0 and n_filled >= OUTLINE_ONLY_SHAPES:
                result.notes.append(f"page {pageno}: no text, {n_filled} filled shapes; "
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
