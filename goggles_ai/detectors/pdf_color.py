"""PDF colour values to sRGB, for judging whether text stands out from what is behind it.

Handles every colour-space family a PDF can use for text or fills (PDF 32000-1 §8.6):

  DeviceGray, CalGray, DeviceRGB, CalRGB, DeviceCMYK   by component count
  ICCBased                                             by its /N (1, 3 or 4), like the device spaces
  Lab                                                  L*a*b* to sRGB through XYZ, using the space's white point
  Indexed                                              the palette entry, in the base space
  Separation, DeviceN                                  the tint transform evaluated (function types 0, 2, 3, 4),
                                                       giving a colour in the alternate space. A colourant named
                                                       /None paints nothing (returned as NO_INK)
  Pattern                                              unknown (None)

When a tint transform can't be evaluated, a tint is taken as ink on white paper: 0 is white, 1 is black. That
is the safe direction for this use: no ink is never read as dark, so text without ink is still found hidden.
"""

from __future__ import annotations

import math
from typing import Optional, Sequence

RGB = tuple[float, float, float]
NO_INK = "no-ink"          # a /None colourant: the operation paints nothing
_DEPTH = 6


def _r(x):
    from pdfminer.pdftypes import resolve1

    return resolve1(x)


def _name(x) -> str:
    from pdfminer.psparser import PSLiteral

    x = _r(x)
    if isinstance(x, PSLiteral):
        return str(x.name)
    if isinstance(x, bytes):
        return x.decode("latin-1")
    return str(x)


def _nums(v) -> list[float]:
    v = _r(v)
    if isinstance(v, (int, float)):
        return [float(v)]
    if isinstance(v, (list, tuple)):
        out = []
        for x in v:
            x = _r(x)
            if isinstance(x, (int, float)):
                out.append(float(x))
        return out
    return []


def _clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if x < lo else hi if x > hi else x


def _attrs(obj) -> dict:
    a = getattr(obj, "attrs", None)
    return a if isinstance(a, dict) else (obj if isinstance(obj, dict) else {})


# ── colour spaces ─────────────────────────────────────────────────────────────

def components(spec) -> int:
    """How many numbers a colour in this space takes."""
    spec = _r(spec)
    if spec is None:
        return 1
    if not isinstance(spec, list):
        n = _name(spec)
        return {"DeviceGray": 1, "G": 1, "CalGray": 1, "DeviceRGB": 3, "RGB": 3, "CalRGB": 3,
                "DeviceCMYK": 4, "CMYK": 4, "Lab": 3, "Pattern": 1, "Indexed": 1, "I": 1}.get(n, 1)
    fam = _name(spec[0]) if spec else ""
    if fam == "ICCBased" and len(spec) > 1:
        n = _attrs(_r(spec[1])).get("N")
        return int(_r(n)) if isinstance(_r(n), int) else 3
    if fam == "DeviceN" and len(spec) > 1:
        names = _r(spec[1])
        return len(names) if isinstance(names, list) else 1
    if fam in ("Separation", "Indexed", "I", "Pattern"):
        return 1
    if fam in ("Lab", "CalRGB"):
        return 3
    return components(fam)


def to_rgb(spec, values, depth: int = 0):
    """sRGB 0-255 for a colour, NO_INK for a /None colourant, or None when unknown (patterns, bad data)."""
    if depth > _DEPTH:
        return None
    vals = _nums(values)
    spec = _r(spec)
    if spec is None:
        return _device(vals)
    if not isinstance(spec, list):
        n = _name(spec)
        if n == "Pattern":
            return None
        if n in ("DeviceGray", "G", "CalGray"):
            return _device(vals[:1])
        if n in ("DeviceRGB", "RGB", "CalRGB"):
            return _device(vals[:3])
        if n in ("DeviceCMYK", "CMYK"):
            return _device(vals[:4])
        return _device(vals)
    if not spec:
        return None
    fam = _name(spec[0])
    try:
        if fam in ("CalGray", "CalRGB", "DeviceGray", "DeviceRGB", "DeviceCMYK"):
            return to_rgb(fam, vals, depth + 1)
        if fam == "ICCBased":
            prof = _r(spec[1]) if len(spec) > 1 else None
            a = _attrs(prof)
            n = _r(a.get("N"))
            if n == 3 and len(vals) >= 3 and _icc_space(prof) == b"Lab ":
                # a Lab profile: the numbers are L* a* b*, not RGB (PDF 32000-1 §8.6.5.5)
                rng = _nums(a.get("Range"))
                return _lab({"WhitePoint": [0.9642, 1.0, 0.8249], "Range": rng[2:6] if len(rng) >= 6
                             else [-128, 127, -128, 127]}, vals[:3])
            if n in (1, 3, 4) and len(vals) >= n:
                return _device(vals[:n])
            alt = a.get("Alternate")
            return to_rgb(alt, vals, depth + 1) if alt is not None else _device(vals)
        if fam == "Lab":
            return _lab(spec[1] if len(spec) > 1 else {}, vals)
        if fam in ("Indexed", "I"):
            return _indexed(spec, vals, depth)
        if fam == "Separation":
            return _tinted([spec[1]] if len(spec) > 1 else [], spec[2] if len(spec) > 2 else None,
                           spec[3] if len(spec) > 3 else None, vals[:1], depth)
        if fam == "DeviceN":
            names = _r(spec[1]) if len(spec) > 1 else []
            return _tinted(names if isinstance(names, list) else [names], spec[2] if len(spec) > 2 else None,
                           spec[3] if len(spec) > 3 else None, vals, depth)
        if fam == "Pattern":
            return None
    except Exception:  # malformed colour space: unknown, never a guess
        return None
    return None


def _icc_space(profile) -> bytes:
    """The data colour space signature in an ICC profile's header (bytes 16-19): b"RGB ", b"Lab ", ..."""
    try:
        head = profile.get_data()[:20] if hasattr(profile, "get_data") else b""
    except Exception:
        return b""
    return head[16:20]


def _device(c: Sequence[float]) -> Optional[RGB]:
    c = [_clamp(x) for x in c]
    if len(c) == 1:
        return (c[0] * 255,) * 3
    if len(c) == 3:
        return (c[0] * 255, c[1] * 255, c[2] * 255)
    if len(c) == 4:
        k = c[3]
        return tuple(255 * (1 - x) * (1 - k) for x in c[:3])
    return None


def _indexed(spec, vals, depth):
    if len(spec) < 4 or not vals:
        return None
    base, hival, lookup = spec[1], _r(spec[2]), _r(spec[3])
    if hasattr(lookup, "get_data"):
        lookup = lookup.get_data()
    if isinstance(lookup, str):
        lookup = lookup.encode("latin-1")
    if not isinstance(lookup, (bytes, bytearray)) or not isinstance(hival, int):
        return None
    n = components(base)
    i = int(round(_clamp(vals[0], 0, hival)))
    entry = lookup[i * n:(i + 1) * n]
    if len(entry) < n:
        return None
    fam = _name(_r(base)[0]) if isinstance(_r(base), list) else _name(base)
    if fam == "Lab":       # Lab palette entries are scaled into the Range
        a = _attrs(_r(_r(base)[1])) if isinstance(_r(base), list) and len(_r(base)) > 1 else {}
        rng = _nums(a.get("Range")) or [-100, 100, -100, 100]
        b = [x / 255 for x in entry]
        return _lab(_r(base)[1], [b[0] * 100, rng[0] + b[1] * (rng[1] - rng[0]), rng[2] + b[2] * (rng[3] - rng[2])])
    return to_rgb(base, [x / 255 for x in entry], depth + 1)


def _tinted(names, alt, fn, tints, depth):
    names = [_name(n) for n in names]
    if names and all(n == "None" for n in names):
        return NO_INK
    tints = [_clamp(t) for t in tints] or [1.0]
    if names == ["All"]:
        return (255 * (1 - tints[0]),) * 3       # registration: every plate, so dark
    try:
        out = evaluate(fn, tints)
    except Exception:
        out = None
    if out is not None and alt is not None:
        rgb = to_rgb(alt, out, depth + 1)
        if rgb is not None and rgb != NO_INK:
            return rgb
    ink = 1.0
    for t in tints:
        ink *= 1 - t
    return (255 * ink,) * 3                        # fallback: tints as ink on white paper


# ── functions (PDF 32000-1 §7.10) ─────────────────────────────────────────────

def evaluate(fn, inputs: list[float]) -> Optional[list[float]]:
    fn = _r(fn)
    if isinstance(fn, list):                       # an array of 1-output functions
        outs = []
        for f in fn:
            o = evaluate(f, inputs)
            if not o:
                return None
            outs.append(o[0])
        return outs
    a = _attrs(fn)
    if not a:
        return None
    ftype = _r(a.get("FunctionType"))
    dom = _nums(a.get("Domain"))
    x = [(_clamp(v, dom[2 * i], dom[2 * i + 1]) if len(dom) > 2 * i + 1 else v) for i, v in enumerate(inputs)]
    if ftype == 2:
        c0, c1 = _nums(a.get("C0")) or [0.0], _nums(a.get("C1")) or [1.0]
        n = float(_r(a.get("N")) or 1.0)
        t = x[0] if x else 0.0
        out = [c0[i] + (t ** n if t >= 0 else 0.0) * (c1[i] - c0[i]) for i in range(min(len(c0), len(c1)))]
    elif ftype == 3:
        out = _stitch(a, x[0] if x else 0.0, dom)
    elif ftype == 4:
        out = _postscript(fn.get_data() if hasattr(fn, "get_data") else b"", x)
    elif ftype == 0:
        out = _sampled(fn, a, x)
    else:
        return None
    if out is None:
        return None
    rng = _nums(a.get("Range"))
    if rng:
        out = [_clamp(v, rng[2 * i], rng[2 * i + 1]) if len(rng) > 2 * i + 1 else v for i, v in enumerate(out)]
    return out


def _stitch(a, t, dom):
    fns = _r(a.get("Functions")) or []
    bounds = _nums(a.get("Bounds"))
    enc = _nums(a.get("Encode"))
    lo, hi = (dom[0], dom[1]) if len(dom) >= 2 else (0.0, 1.0)
    edges = [lo] + bounds + [hi]
    k = 0
    while k < len(bounds) and t >= bounds[k]:
        k += 1
    k = min(k, len(fns) - 1)
    e0, e1 = (enc[2 * k], enc[2 * k + 1]) if len(enc) > 2 * k + 1 else (0.0, 1.0)
    a0, a1 = edges[k], edges[k + 1]
    u = e0 if a1 == a0 else e0 + (t - a0) * (e1 - e0) / (a1 - a0)
    return evaluate(fns[k], [u])


def _sampled(fn, a, x):
    size = [int(s) for s in _nums(a.get("Size"))]
    bps = int(_r(a.get("BitsPerSample")) or 8)
    rng = _nums(a.get("Range"))
    nout = len(rng) // 2
    if not size or not nout or bps not in (1, 2, 4, 8, 12, 16, 24, 32):
        return None
    enc = _nums(a.get("Encode")) or [v for s in size for v in (0, s - 1)]
    dec = _nums(a.get("Decode")) or rng
    dom = _nums(a.get("Domain"))
    data = fn.get_data()
    maxv = (1 << bps) - 1

    def sample(idx: list[int]) -> list[float]:
        pos, stride = 0, 1
        for i, s in zip(idx, size):
            pos += i * stride
            stride *= s
        out = []
        for j in range(nout):
            bit = (pos * nout + j) * bps
            if bps % 8 == 0:
                byte = bit // 8
                chunk = data[byte:byte + bps // 8]
                if len(chunk) < bps // 8:
                    return [0.0] * nout
                v = int.from_bytes(chunk, "big")
            else:
                byte, off = divmod(bit, 8)
                if byte >= len(data):
                    return [0.0] * nout
                v = (data[byte] >> (8 - off - bps)) & maxv
            out.append(dec[2 * j] + v * (dec[2 * j + 1] - dec[2 * j]) / maxv)
        return out

    e = []
    for i, v in enumerate(x[:len(size)]):
        d0, d1 = (dom[2 * i], dom[2 * i + 1]) if len(dom) > 2 * i + 1 else (0.0, 1.0)
        u = enc[2 * i] + (v - d0) * (enc[2 * i + 1] - enc[2 * i]) / ((d1 - d0) or 1.0)
        e.append(_clamp(u, 0, size[i] - 1))
    if len(size) == 1:                             # linear between the two nearest samples
        i0 = int(math.floor(e[0]))
        i1 = min(i0 + 1, size[0] - 1)
        f = e[0] - i0
        s0, s1 = sample([i0]), sample([i1])
        return [s0[j] + f * (s1[j] - s0[j]) for j in range(nout)]
    return sample([int(round(v)) for v in e])      # several inputs: nearest sample


_PS_OPS = {
    "add": (2, lambda a, b: [a + b]), "sub": (2, lambda a, b: [a - b]), "mul": (2, lambda a, b: [a * b]),
    "div": (2, lambda a, b: [a / b if b else 0.0]), "idiv": (2, lambda a, b: [int(a) // int(b) if int(b) else 0]),
    "mod": (2, lambda a, b: [int(a) % int(b) if int(b) else 0]), "exp": (2, lambda a, b: [abs(a) ** b]),
    "atan": (2, lambda a, b: [math.degrees(math.atan2(a, b)) % 360]),
    "eq": (2, lambda a, b: [a == b]), "ne": (2, lambda a, b: [a != b]), "gt": (2, lambda a, b: [a > b]),
    "ge": (2, lambda a, b: [a >= b]), "lt": (2, lambda a, b: [a < b]), "le": (2, lambda a, b: [a <= b]),
    "and": (2, lambda a, b: [a and b if isinstance(a, bool) else int(a) & int(b)]),
    "or": (2, lambda a, b: [a or b if isinstance(a, bool) else int(a) | int(b)]),
    "xor": (2, lambda a, b: [a != b if isinstance(a, bool) else int(a) ^ int(b)]),
    "bitshift": (2, lambda a, b: [int(a) << int(b) if b >= 0 else int(a) >> -int(b)]),
    "neg": (1, lambda a: [-a]), "abs": (1, lambda a: [abs(a)]), "ceiling": (1, lambda a: [math.ceil(a)]),
    "floor": (1, lambda a: [math.floor(a)]), "round": (1, lambda a: [math.floor(a + 0.5)]),
    "truncate": (1, lambda a: [math.trunc(a)]), "sqrt": (1, lambda a: [math.sqrt(abs(a))]),
    "sin": (1, lambda a: [math.sin(math.radians(a))]), "cos": (1, lambda a: [math.cos(math.radians(a))]),
    "ln": (1, lambda a: [math.log(a) if a > 0 else 0.0]), "log": (1, lambda a: [math.log10(a) if a > 0 else 0.0]),
    "cvi": (1, lambda a: [int(a)]), "cvr": (1, lambda a: [float(a)]),
    "not": (1, lambda a: [not a if isinstance(a, bool) else ~int(a)]),
    "dup": (1, lambda a: [a, a]), "pop": (1, lambda a: []), "exch": (2, lambda a, b: [b, a]),
}


def _ps_parse(src: str):
    toks = src.replace("{", " { ").replace("}", " } ").split()
    pos = 0

    def block():
        nonlocal pos
        out = []
        while pos < len(toks):
            t = toks[pos]
            pos += 1
            if t == "{":
                out.append(block())
            elif t == "}":
                return out
            else:
                out.append(t)
        return out

    prog = block()
    return prog[0] if len(prog) == 1 and isinstance(prog[0], list) else prog


def _ps_run(prog, stack, steps):
    for t in prog:
        steps[0] += 1
        if steps[0] > 10000:
            raise ValueError("PostScript function too long")
        if isinstance(t, list):
            stack.append(t)
        elif t == "true":
            stack.append(True)
        elif t == "false":
            stack.append(False)
        elif t == "if":
            body, cond = stack.pop(), stack.pop()
            if cond:
                _ps_run(body, stack, steps)
        elif t == "ifelse":
            b2, b1, cond = stack.pop(), stack.pop(), stack.pop()
            _ps_run(b1 if cond else b2, stack, steps)
        elif t == "copy":
            n = int(stack.pop())
            stack.extend(stack[-n:] if n else [])
        elif t == "index":
            n = int(stack.pop())
            stack.append(stack[-1 - n])
        elif t == "roll":
            j, n = int(stack.pop()), int(stack.pop())
            if n:
                top = stack[-n:]
                j %= n
                stack[-n:] = top[-j:] + top[:-j] if j else top
        elif t in _PS_OPS:
            k, f = _PS_OPS[t]
            args = [stack.pop() for _ in range(k)][::-1]
            stack.extend(f(*args))
        else:
            stack.append(float(t))


def _postscript(data: bytes, x: list[float]) -> list[float]:
    prog = _ps_parse(data.decode("latin-1"))
    stack: list = list(x)
    _ps_run(prog, stack, [0])
    return [float(v) for v in stack]


# ── Lab and colour difference ────────────────────────────────────────────────

def _lab(params, vals) -> Optional[RGB]:
    a = _attrs(_r(params))
    wp = _nums(a.get("WhitePoint")) or [0.9505, 1.0, 1.089]
    rng = _nums(a.get("Range")) or [-100, 100, -100, 100]
    if len(vals) < 3:
        return None
    L = _clamp(vals[0], 0, 100)
    A = _clamp(vals[1], rng[0], rng[1])
    B = _clamp(vals[2], rng[2], rng[3])
    fy = (L + 16) / 116
    fx, fz = fy + A / 500, fy - B / 200

    def g(t):
        return t ** 3 if t > 6 / 29 else 3 * (6 / 29) ** 2 * (t - 4 / 29)

    X, Y, Z = wp[0] * g(fx), wp[1] * g(fy), wp[2] * g(fz)
    # adapt the space's white to D65 (von Kries, simple scaling) and go to linear sRGB
    X, Y, Z = X * 0.9505 / wp[0], Y * 1.0 / wp[1], Z * 1.089 / wp[2]
    r = 3.2406 * X - 1.5372 * Y - 0.4986 * Z
    gg = -0.9689 * X + 1.8758 * Y + 0.0415 * Z
    b = 0.0557 * X - 0.2040 * Y + 1.0570 * Z

    def enc(c):
        c = _clamp(c)
        return 255 * (12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055)

    return (enc(r), enc(gg), enc(b))


def srgb_to_lab(c: RGB) -> tuple[float, float, float]:
    def lin(v):
        v /= 255
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(x) for x in c)
    X = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.9505
    Y = 0.2126 * r + 0.7152 * g + 0.0722 * b
    Z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.089

    def f(t):
        return t ** (1 / 3) if t > (6 / 29) ** 3 else t / (3 * (6 / 29) ** 2) + 4 / 29

    fx, fy, fz = f(X), f(Y), f(Z)
    return (116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz))


def delta_e(a: RGB, b: RGB) -> float:
    """CIE76 colour difference: about 2.3 is the smallest difference people notice side by side."""
    la, lb = srgb_to_lab(a), srgb_to_lab(b)
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(la, lb)))


__all__ = ["to_rgb", "components", "evaluate", "delta_e", "srgb_to_lab", "NO_INK"]
