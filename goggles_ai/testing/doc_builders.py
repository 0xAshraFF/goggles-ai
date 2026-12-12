"""Tiny PDF and DOCX writers for tests and evaluations.

They write exactly the operators or XML asked for, so each hiding trick can be
tested on its own. Real-world files (from Chromium, Word) are tested separately.

    pdf = make_pdf([[text(72, 700, "Jane Doe", size=20), text(72, 680, "keywords", color=(1, 1, 1))]])
    docx = make_docx([para(run("Visible")), para(run("hidden", vanish=True))])
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from typing import Optional
from xml.sax.saxutils import escape


# ── PDF ───────────────────────────────────────────────────────────────────────

def _pdf_str(s: str) -> str:
    return "(" + s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") + ")"


def text(x: float, y: float, s: str, size: float = 11, color: tuple = (0, 0, 0), render: int = 0,
         gs: Optional[str] = None, oc: Optional[str] = None) -> str:
    """Content-stream operators that draw one line of Helvetica text."""
    ops = []
    if oc:
        ops.append(f"/OC /{oc} BDC")
    ops.append("q")
    if gs:
        ops.append(f"/{gs} gs")
    ops.append(f"{color[0]} {color[1]} {color[2]} rg")
    ops.append(f"BT /F1 {size} Tf {render} Tr {x} {y} Td {_pdf_str(s)} Tj ET")
    ops.append("Q")
    if oc:
        ops.append("EMC")
    return "\n".join(ops)


def rect(x: float, y: float, w: float, h: float, color: tuple = (1, 1, 1)) -> str:
    return f"q {color[0]} {color[1]} {color[2]} rg {x} {y} {w} {h} re f Q"


def image(x: float, y: float, w: float, h: float) -> str:
    return f"q {w} 0 0 {h} {x} {y} cm /Im1 Do Q"


@dataclass
class PdfOptions:
    off_layer: bool = False        # define an optional-content group /L1 that is OFF
    transparent_gs: bool = False   # define /GS0 with fill alpha 0
    with_image: bool = False       # define /Im1, a 2x2 grey image
    info: dict = field(default_factory=dict)
    annots: dict = field(default_factory=dict)        # page index -> list of annotation dict bodies
    orphan_fields: list = field(default_factory=list)  # AcroForm field dicts with no widget on any page
    outlines: list = field(default_factory=list)       # bookmark titles, each pointing at page 1
    # raw building blocks for colour and geometry tests. extra_objects are written first, so the first is
    # object 1, the next object 2 and so on: refer to them as "1 0 R" in the dicts below
    extra_objects: list = field(default_factory=list)  # object bodies (str or bytes, streams included)
    colorspaces: dict = field(default_factory=dict)    # resource name -> colour space (inline or "N 0 R")
    extgstates: dict = field(default_factory=dict)     # resource name -> graphics state dict
    xobjects: dict = field(default_factory=dict)       # resource name -> "N 0 R"
    mediabox: Optional[tuple] = None
    page_extra: str = ""                               # added to every page dict, e.g. "/Rotate 90"


def make_pdf(pages: list[list[str]], opts: Optional[PdfOptions] = None, size=(612, 792)) -> bytes:
    """A PDF with one page per list of content-stream snippets."""
    opts = opts or PdfOptions()
    objs: list[bytes] = []

    def add(body: str | bytes) -> int:
        objs.append(body.encode("latin-1") if isinstance(body, str) else body)
        return len(objs)

    for body in opts.extra_objects:
        add(body)
    font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    ocg = add("<< /Type /OCG /Name (Hidden layer) >>") if opts.off_layer else None
    gs = add("<< /Type /ExtGState /ca 0 >>") if opts.transparent_gs else None
    img = None
    if opts.with_image:
        data = bytes([128, 128, 128] * 4)
        img = add(f"<< /Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB "
                  f"/BitsPerComponent 8 /Length {len(data)} >>\nstream\n".encode("latin-1") + data + b"\nendstream")
    res = f"<< /Font << /F1 {font} 0 R >>"
    if ocg:
        res += f" /Properties << /L1 {ocg} 0 R >>"
    gstates = ({"GS0": f"{gs} 0 R"} if gs else {}) | opts.extgstates
    if gstates:
        res += " /ExtGState << " + " ".join(f"/{k} {v}" for k, v in gstates.items()) + " >>"
    xobjs = ({"Im1": f"{img} 0 R"} if img else {}) | opts.xobjects
    if xobjs:
        res += " /XObject << " + " ".join(f"/{k} {v}" for k, v in xobjs.items()) + " >>"
    if opts.colorspaces:
        res += " /ColorSpace << " + " ".join(f"/{k} {v}" for k, v in opts.colorspaces.items()) + " >>"
    res += " >>"
    mb = opts.mediabox or (0, 0, size[0], size[1])
    # annotations come first so the page objects can refer to them
    annot_ids: dict[int, list[int]] = {i: [add(a) for a in bodies] for i, bodies in opts.annots.items()}
    field_ids = [i for ids in annot_ids.values() for i in ids if b"/FT" in objs[i - 1]]
    field_ids += [add(f) for f in opts.orphan_fields]
    pages_id = len(objs) + 2 * len(pages) + 1
    kids = []
    for n, snippets in enumerate(pages):
        stream = "\n".join(snippets).encode("latin-1")
        c = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
        annots = f" /Annots [{' '.join(f'{a} 0 R' for a in annot_ids[n])}]" if annot_ids.get(n) else ""
        kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [{' '.join(str(v) for v in mb)}] "
                        f"/Resources {res} /Contents {c} 0 R{annots} {opts.page_extra} >>"))
    assert add(f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {len(kids)} >>") == pages_id
    catalog = f"<< /Type /Catalog /Pages {pages_id} 0 R"
    if field_ids:
        catalog += f" /AcroForm << /Fields [{' '.join(f'{i} 0 R' for i in field_ids)}] >>"
    if opts.outlines:
        first = len(objs) + 1
        n = len(opts.outlines)
        root_id = first + n
        for i, title in enumerate(opts.outlines):
            links = (f" /Prev {first + i - 1} 0 R" if i else "") + (f" /Next {first + i + 1} 0 R" if i < n - 1 else "")
            add(f"<< /Title {_pdf_str(title)} /Parent {root_id} 0 R /Dest [{kids[0]} 0 R /Fit]{links} >>")
        add(f"<< /Type /Outlines /First {first} 0 R /Last {first + n - 1} 0 R /Count {n} >>")
        catalog += f" /Outlines {root_id} 0 R"
    if ocg:
        catalog += f" /OCProperties << /OCGs [{ocg} 0 R] /D << /OFF [{ocg} 0 R] >> >>"
    root = add(catalog + " >>")
    info = None
    if opts.info:
        info = add("<< " + " ".join(f"/{k} {_pdf_str(v)}" for k, v in opts.info.items()) + " >>")

    out = io.BytesIO()
    out.write(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    trailer = f"trailer\n<< /Size {len(objs) + 1} /Root {root} 0 R"
    if info:
        trailer += f" /Info {info} 0 R"
    out.write((trailer + f" >>\nstartxref\n{xref}\n%%EOF\n").encode("latin-1"))
    return out.getvalue()


# ── DOCX ──────────────────────────────────────────────────────────────────────

_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_NS = (_W + ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
       ' xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"'
       ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
       ' xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"'
       ' xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"'
       ' xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml"'
       ' xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup"')


def run(s: str, vanish: bool = False, color: Optional[str] = None, size_pt: Optional[float] = None,
        shade: Optional[str] = None, style: Optional[str] = None, theme_color: Optional[str] = None) -> str:
    rpr = ""
    if style:
        rpr += f'<w:rStyle w:val="{style}"/>'
    if vanish:
        rpr += "<w:vanish/>"
    if color or theme_color:
        rpr += f'<w:color w:val="{color or "FFFFFF"}"' + (f' w:themeColor="{theme_color}"' if theme_color else "") + "/>"
    if size_pt is not None:
        rpr += f'<w:sz w:val="{int(size_pt * 2)}"/>'
    if shade:
        rpr += f'<w:shd w:val="clear" w:color="auto" w:fill="{shade}"/>'
    return f'<w:r>{"<w:rPr>" + rpr + "</w:rPr>" if rpr else ""}<w:t xml:space="preserve">{escape(s)}</w:t></w:r>'


def para(*runs: str, shade: Optional[str] = None, style: Optional[str] = None) -> str:
    ppr = ""
    if style:
        ppr += f'<w:pStyle w:val="{style}"/>'
    if shade:
        ppr += f'<w:shd w:val="clear" w:color="auto" w:fill="{shade}"/>'
    return f'<w:p>{"<w:pPr>" + ppr + "</w:pPr>" if ppr else ""}{"".join(runs)}</w:p>'


def table_cell(content: str, shade: Optional[str] = None) -> str:
    tcpr = f'<w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="{shade}"/></w:tcPr>' if shade else ""
    return f"<w:tbl><w:tr><w:tc>{tcpr}{content}</w:tc></w:tr></w:tbl>"


def _fill_xml(fill: Optional[str]) -> str:
    if fill is None:
        return ""
    if fill == "none":
        return "<a:noFill/>"
    if fill == "picture":
        return '<a:blipFill><a:blip/></a:blipFill>'
    if fill.startswith("scheme:"):
        return f'<a:solidFill><a:schemeClr val="{fill[7:]}"/></a:solidFill>'
    return f'<a:solidFill><a:srgbClr val="{fill}"/></a:solidFill>'


def _anchor(graphic: str, x_emu: int, y_emu: int, cx: int, cy: int, behind: bool, height: int,
            rel: str = "page", uri: str = "http://schemas.microsoft.com/office/word/2010/wordprocessingShape") -> str:
    return (
        '<w:p><w:r><mc:AlternateContent><mc:Choice Requires="wps"><w:drawing>'
        f'<wp:anchor distT="0" distB="0" distL="0" distR="0" simplePos="0" relativeHeight="{height}" '
        f'behindDoc="{1 if behind else 0}" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/>'
        f'<wp:positionH relativeFrom="{rel}"><wp:posOffset>{x_emu}</wp:posOffset></wp:positionH>'
        f'<wp:positionV relativeFrom="{rel}"><wp:posOffset>{y_emu}</wp:posOffset></wp:positionV>'
        f'<wp:extent cx="{cx}" cy="{cy}"/><wp:wrapNone/><wp:docPr id="{height}" name="Shape {height}"/>'
        f'<a:graphic><a:graphicData uri="{uri}">{graphic}'
        '</a:graphicData></a:graphic></wp:anchor></w:drawing></mc:Choice></mc:AlternateContent></w:r></w:p>'
    )


def textbox(content: str, x_emu: int, y_emu: int, cx: int = 914400, cy: int = 457200,
            fill: Optional[str] = None, behind: bool = False, height: int = 1) -> str:
    """An anchored DrawingML text box at an absolute page position (EMU), wrapped in a paragraph.
    `fill`: None (no fill element), "none", a hex colour, "scheme:<name>" or "picture"."""
    sp = f"<wps:spPr>{_fill_xml(fill)}</wps:spPr>" if fill is not None else ""
    return _anchor(f'<wps:wsp>{sp}<wps:txbx><w:txbxContent>{content}</w:txbxContent></wps:txbx><wps:bodyPr/></wps:wsp>',
                   x_emu, y_emu, cx, cy, behind, height)


def shape(x_emu: int, y_emu: int, cx: int, cy: int, fill: str = "000000", behind: bool = True,
          height: int = 1, geom: str = "rect", rel: str = "page") -> str:
    """A filled DrawingML shape with no text, anchored at a position (EMU), wrapped in a paragraph."""
    return _anchor(f'<wps:wsp><wps:spPr><a:prstGeom prst="{geom}"><a:avLst/></a:prstGeom>{_fill_xml(fill)}'
                   '</wps:spPr><wps:bodyPr/></wps:wsp>', x_emu, y_emu, cx, cy, behind, height, rel)


def group(children: list[tuple[int, int, int, int, str]], x_emu: int, y_emu: int, cx: int, cy: int,
          ch_cx: int, ch_cy: int, behind: bool = True, height: int = 1) -> str:
    """A group of filled rectangles; children are (x, y, cx, cy, fill) in the group's own coordinates."""
    kids = "".join(
        f'<wps:wsp><wps:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{w}" cy="{h}"/></a:xfrm>'
        f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>{_fill_xml(f)}</wps:spPr><wps:bodyPr/></wps:wsp>'
        for x, y, w, h, f in children)
    g = (f'<wpg:wgp><wpg:cNvGrpSpPr/><wpg:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/>'
         f'<a:chOff x="0" y="0"/><a:chExt cx="{ch_cx}" cy="{ch_cy}"/></a:xfrm></wpg:grpSpPr>{kids}</wpg:wgp>')
    return _anchor(g, x_emu, y_emu, cx, cy, behind, height,
                   uri="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup")


def run_fill(s: str, color: str = "000000", fill: Optional[str] = None, outline: bool = False) -> str:
    """A run with w:color plus a Word 2010 text fill (w14:textFill): a hex colour, "scheme:<name>" or "none"."""
    tf = ""
    if fill == "none":
        tf = "<w14:textFill><w14:noFill/></w14:textFill>"
    elif fill and fill.startswith("scheme:"):
        tf = f'<w14:textFill><w14:solidFill><w14:schemeClr w14:val="{fill[7:]}"/></w14:solidFill></w14:textFill>'
    elif fill:
        tf = f'<w14:textFill><w14:solidFill><w14:srgbClr w14:val="{fill}"/></w14:solidFill></w14:textFill>'
    if outline:
        tf = '<w14:textOutline w14:w="9525"><w14:solidFill><w14:srgbClr w14:val="000000"/></w14:solidFill></w14:textOutline>' + tf
    return (f'<w:r><w:rPr><w:color w:val="{color}"/>{tf}</w:rPr>'
            f'<w:t xml:space="preserve">{escape(s)}</w:t></w:r>')


def make_docx(body: list[str], styles: str = "", background: Optional[str] = None,
              header: Optional[str] = None, theme: Optional[dict] = None) -> bytes:
    """A minimal .docx: `body` is a list of paragraph/table XML snippets. `theme` maps clrScheme names
    (dk1, lt1, accent1, ...) to hex colours for a word/theme/theme1.xml."""
    bg = f'<w:background w:color="{background}"/>' if background else ""
    href = '<w:headerReference w:type="default" r:id="rId2"/>' if header else ""
    doc = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {_NS}>{bg}<w:body>'
           + "".join(body)
           + f'<w:sectPr>{href}<w:pgSz w:w="12240" w:h="15840"/>'
           '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720"/>'
           '</w:sectPr></w:body></w:document>')
    style_xml = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles {_W}>'
                 '<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>'
                 f"{styles}</w:styles>")
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            "</Relationships>")
    doc_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
                + ('<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>' if header else "")
                + "</Relationships>")
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
          + ('<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>' if header else "")
          + "</Types>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", doc)
        z.writestr("word/styles.xml", style_xml)
        z.writestr("word/_rels/document.xml.rels", doc_rels)
        if theme:
            scheme = "".join(f'<a:{k}><a:srgbClr val="{v}"/></a:{k}>' for k, v in theme.items())
            z.writestr("word/theme/theme1.xml",
                       '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                       '<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="T">'
                       f'<a:themeElements><a:clrScheme name="T">{scheme}</a:clrScheme></a:themeElements></a:theme>')
        if header:
            z.writestr("word/header1.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:hdr {_NS}>{header}</w:hdr>')
    return buf.getvalue()
