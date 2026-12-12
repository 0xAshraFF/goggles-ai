"""Main scanner orchestrator.

Provides three entry points:
  scan()      — scan raw content string or bytes
  scan_url()  — fetch a URL and scan (also runs cloaking detection)
  scan_file() — scan a local file

Tier escalation: T1 always runs. T2 runs for image content. T3 runs if T2
flags an image as suspicious.
"""

from __future__ import annotations

import logging
import mimetypes
import time
from pathlib import Path
from typing import Optional, Union

import requests

from goggles_ai import alerts as _alerts
from goggles_ai.models import DEFAULT_POLICY, ScanPolicy, ScanResult, Threat, ThreatType
from goggles_ai.detectors import css_hidden_text, html_injection, unicode_stego
from goggles_ai.detectors import image_triage, stego_deep, cloaking
from goggles_ai.sanitizers import html_sanitizer, image_sanitizer, text_sanitizer

logger = logging.getLogger(__name__)

# Content-type categories
_HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})
_TEXT_TYPES = frozenset({"text/plain", "text/markdown", "text/csv"})
_PDF_TYPES = frozenset({"application/pdf", "application/x-pdf"})
_DOCX_TYPES = frozenset({"application/vnd.openxmlformats-officedocument.wordprocessingml.document"})
_IMAGE_TYPES = frozenset({
    "image/jpeg", "image/png", "image/gif", "image/webp",
    "image/bmp", "image/tiff",
})

_REQUEST_TIMEOUT = 15
_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)


def scan(
    content: Union[str, bytes],
    content_type: str = "text/html",
    filename: str = "",
    deep: bool = False,
    policy: Optional[ScanPolicy] = None,
    on_alert: _alerts.Handlers = None,
    source: str = "",
    visible_injection=False,
) -> ScanResult:
    """Scan raw content for hidden-channel injection and steganography threats.

    Args:
        content: HTML string, plain text, or raw image bytes.
        content_type: MIME type hint (e.g. 'text/html', 'image/png').
        filename: Optional filename for extension-based type detection.
        deep: If True, force Tier 3 analysis even if Tier 2 score is borderline.
        policy: Decides the result's action. Defaults to DEFAULT_POLICY.
        on_alert: Handler(s) called if the result alerts; see goggles_ai.alerts.
        source: Label for alerts (a URL, path or name). Optional.
        visible_injection: Also run the optional classifier on the visible text (True, or a
            VisibleInjectionClassifier). Off by default; needs the [classifier] extra and its model.

    Returns:
        ScanResult with threats, sanitized content, and timing info.
    """
    start = time.monotonic()
    all_threats: list[Threat] = []
    tier_timings: dict[str, int] = {}
    sanitized: Optional[str] = None
    text_content: Optional[str] = content if isinstance(content, str) else None

    ct = content_type.lower().split(";")[0].strip()
    doc_kind = _document_kind(content, ct, filename)

    # ── Tier 1 ────────────────────────────────────────────────────────────
    t1_start = time.monotonic()

    if doc_kind:
        result = _scan_document(content if isinstance(content, bytes) else content.encode("latin-1", "replace"),
                                doc_kind, start, policy)
        result = _visible_layer(result, visible_injection, start, policy, is_html=False)
        _alerts.dispatch(result, on_alert, source or filename)
        return result

    if ct in _HTML_TYPES or (isinstance(content, str) and _looks_like_html(content)):
        html = text_content if text_content is not None else content.decode("utf-8", errors="replace")
        text_content = html
        ct = "text/html"

        # Parse once; every HTML check and the sanitizer share the tree.
        soup = _parse_html(html)
        css_analysis = css_hidden_text.analyze(soup)
        all_threats.extend(css_hidden_text.threats_from(css_analysis))
        html_findings, _ = html_injection.analyze(soup, css_analysis.visible_grams)
        all_threats.extend(html_injection.threats_from(html_findings))

        # Unicode tricks anywhere in the document text
        visible_text = soup.get_text(separator=" ")
        uni_result = unicode_stego.detect(visible_text)
        all_threats.extend(uni_result.threats)

    elif ct in _TEXT_TYPES or isinstance(content, str):
        text = text_content if text_content is not None else content.decode("utf-8", errors="replace")
        text_content = text
        ct = ct if ct in _TEXT_TYPES else "text/plain"

        uni_result = unicode_stego.detect(text)
        all_threats.extend(uni_result.threats)

    elif ct in _IMAGE_TYPES or isinstance(content, bytes):
        # Image: skip to Tier 2
        pass

    tier_timings["t1"] = _ms(t1_start)

    # ── Tier 2: image analysis ─────────────────────────────────────────────
    image_data: Optional[bytes] = None
    triage_result = None

    if ct in _IMAGE_TYPES or isinstance(content, bytes):
        image_data = content if isinstance(content, bytes) else content.encode()

        t2_start = time.monotonic()
        triage_result = image_triage.detect(image_data, filename=filename)
        all_threats.extend(triage_result.threats)
        tier_timings["t2"] = _ms(t2_start)

    # ── Tier 3: deep stego (only if Tier 2 flagged something) ─────────────
    if triage_result and (triage_result.is_suspicious or deep) and image_data:
        t3_start = time.monotonic()
        deep_result = stego_deep.detect(image_data)

        if deep_result.verdict == "stego":
            all_threats.append(
                Threat(
                    type=ThreatType.LSB_STEGANOGRAPHY.value,
                    label="LSB Pixel Steganography (Deep Learning)",
                    severity="critical",
                    tier=3,
                    detail=deep_result.detail,
                    plain_summary=(
                        "Neural network analysis confirms this image contains hidden data "
                        "embedded at the pixel level. Your AI agent may decode and act on "
                        "instructions invisible to the human eye."
                    ),
                    technique=f"SRNet/deep learning detection (confidence {deep_result.confidence:.2%})",
                    outcome="quarantined",
                    location="pixel data (deep analysis)",
                )
            )

        tier_timings["t3"] = _ms(t3_start)

    # ── Sanitize ───────────────────────────────────────────────────────────
    if ct in _HTML_TYPES and text_content is not None:
        sanitized = html_sanitizer.apply(soup, css_analysis, html_findings)
    elif ct in _TEXT_TYPES and text_content is not None:
        sanitized = text_sanitizer.sanitize(text_content)

    # ── Build result ───────────────────────────────────────────────────────
    result = _build_result(all_threats, sanitized, tier_timings, start, policy)
    result = _visible_layer(result, visible_injection, start, policy, is_html=ct in _HTML_TYPES)
    _alerts.dispatch(result, on_alert, source or filename)
    return result


def _visible_layer(result: ScanResult, layer, start: float, policy: Optional[ScanPolicy],
                   is_html: bool) -> ScanResult:
    """Optional classifier over the visible text the agent would receive. Adds its threat, if any."""
    if not layer or result.action == "block" or not result.sanitized_content:
        return result
    from goggles_ai.detectors import visible_injection as vi

    clf = layer if isinstance(layer, vi.VisibleInjectionClassifier) else vi.get_default()
    text = result.sanitized_content
    if is_html:
        from goggles_ai.guard import to_text

        text = to_text(text)
    t0 = time.monotonic()
    extra = vi.threats_for(text, clf)
    timings = dict(result.tier_timings or {}, visible_injection=_ms(t0))
    if not extra:
        return result.model_copy(update={"tier_timings": timings, "scan_time_ms": _ms(start)})
    return _build_result(list(result.threats) + extra, result.sanitized_content, timings, start, policy)


def _fetch(url: str, s: requests.Session, render: bool) -> tuple[bytes, str]:
    if render:
        from goggles_ai.render import render_html

        try:
            return render_html(url).encode("utf-8"), "text/html"
        except ImportError:
            raise
        except Exception as exc:  # Playwright's own errors (timeouts, navigation) become fetch failures
            raise RuntimeError(f"render failed: {exc}") from exc
    resp = s.get(url, headers={"User-Agent": _BROWSER_UA}, timeout=_REQUEST_TIMEOUT, allow_redirects=True)
    resp.raise_for_status()
    return resp.content, resp.headers.get("Content-Type", "text/html").split(";")[0].strip()


def scan_url(
    url: str,
    deep: bool = False,
    session: Optional[requests.Session] = None,
    policy: Optional[ScanPolicy] = None,
    on_alert: _alerts.Handlers = None,
    render: bool = False,
    visible_injection=False,
) -> ScanResult:
    """Fetch a URL and scan it. Also runs cloaking detection.

    Args:
        url: Target URL.
        deep: Force Tier 3 analysis.
        session: Optional requests.Session for testing.
        policy: Decides the result's action. Defaults to DEFAULT_POLICY.
        on_alert: Handler(s) called if the result alerts.
        render: Load the page in headless Chromium first (needs the [render] extra), so text added
            by JavaScript and text hidden by external CSS or scripts is judged too. Off by default.

    Returns:
        ScanResult with all detected threats including cloaking.
    """
    start = time.monotonic()
    all_threats: list[Threat] = []
    tier_timings: dict[str, int] = {}
    sanitized: Optional[str] = None

    s = session or requests.Session()

    # Fetch content
    try:
        content, content_type = _fetch(url, s, render)
    except (requests.RequestException, RuntimeError, OSError) as exc:
        logger.warning("scan_url fetch failed for %s: %s", url, exc)
        fetch_failure = Threat.from_type(
            ThreatType.FETCH_FAILURE,
            detail=f"Failed to fetch {url!r}: {exc}",
            technique="Network or HTTP fetch failure",
            outcome="blocked",
            location=url,
        )
        return _build_result([fetch_failure], None, {}, start, policy, confidence=0.98)  # not an alert

    # Determine filename hint from URL
    filename = url.rsplit("/", 1)[-1].split("?")[0] if "/" in url else ""

    # Scan content
    result = scan(content, content_type=content_type, filename=filename, deep=deep, policy=policy,
                  visible_injection=visible_injection)
    all_threats.extend(result.threats)
    tier_timings.update(result.tier_timings)
    sanitized = result.sanitized_content

    # ── Cloaking detection (Tier 1 supplemental) ──────────────────────────
    if content_type in ("text/html", "application/xhtml+xml"):
        t1_cloak_start = time.monotonic()
        cloak_result = cloaking.detect(url, session=s)
        all_threats.extend(cloak_result.threats)
        tier_timings["t1_cloaking"] = _ms(t1_cloak_start)

    result = _build_result(all_threats, sanitized, tier_timings, start, policy)
    _alerts.dispatch(result, on_alert, url)
    return result


def scan_file(
    path: Union[str, Path],
    deep: bool = False,
    policy: Optional[ScanPolicy] = None,
    on_alert: _alerts.Handlers = None,
    visible_injection=False,
) -> ScanResult:
    """Scan a local file.

    Args:
        path: Path to the file.
        deep: Force Tier 3 analysis for images.
        policy: Decides the result's action. Defaults to DEFAULT_POLICY.

    Returns:
        ScanResult with all detected threats.
    """
    file_path = Path(path)

    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    filename = file_path.name
    content = file_path.read_bytes()

    # Detect content type from extension and/or magic bytes
    mime, _ = mimetypes.guess_type(filename)
    if not mime:
        # Try magic bytes
        from goggles_ai.detectors.image_triage import _detect_mime_from_magic
        mime = _detect_mime_from_magic(content) or "application/octet-stream"

    # Try to decode as text if MIME says so (but never a PDF/DOCX renamed to .txt)
    if mime and mime.startswith("text/") and not _document_kind(content, mime, ""):
        try:
            text_content = content.decode("utf-8")
            return scan(text_content, content_type=mime, filename=filename, deep=deep, policy=policy,
                        on_alert=on_alert, source=str(path), visible_injection=visible_injection)
        except UnicodeDecodeError:
            pass

    return scan(content, content_type=mime or "application/octet-stream", filename=filename, deep=deep,
                policy=policy, on_alert=on_alert, source=str(path), visible_injection=visible_injection)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _document_kind(content: Union[str, bytes], ct: str, filename: str) -> Optional[str]:
    """'pdf', 'docx' or None, from magic bytes first (a resume upload's MIME type is often wrong)."""
    if not isinstance(content, bytes):
        return None
    head = content[:1024]
    name = filename.lower()
    if b"%PDF-" in head:
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        if ct in _DOCX_TYPES or name.endswith((".docx", ".docm", ".dotx")):
            return "docx"
        try:
            import io
            import zipfile

            if "word/document.xml" in zipfile.ZipFile(io.BytesIO(content)).namelist():
                return "docx"
        except Exception:
            return None
    if ct in _PDF_TYPES or name.endswith(".pdf"):
        return "pdf"   # claims to be a PDF but has no header: let the parser say why it can't read it
    if ct in _DOCX_TYPES or name.endswith(".docx"):
        return "docx"
    return None


def _scan_document(data: bytes, kind: str, start: float, policy: Optional[ScanPolicy]) -> ScanResult:
    """PDF or DOCX: hidden-text runs become threats; the sanitized output is the visible text."""
    from goggles_ai.detectors import document_hidden_text

    t0 = time.monotonic()
    if kind == "pdf":
        from goggles_ai.detectors.pdf_hidden_text import analyze_pdf

        analysis = analyze_pdf(data)
    else:
        from goggles_ai.detectors.docx_hidden_text import analyze_docx

        analysis = analyze_docx(data)
    timings = {"t1": _ms(t0)}
    if analysis.error:
        unreadable = Threat.from_type(
            ThreatType.DOCUMENT_UNREADABLE,
            detail=f"{analysis.kind}: {analysis.error}",
            technique="document could not be parsed",
            outcome="blocked",
            location=analysis.kind,
        ).model_copy(update={"alert": False})
        return _build_result([unreadable], None, timings, start, policy)
    threats = document_hidden_text.threats_from(analysis)
    # Unicode tricks in the visible text (zero-width, tag characters, homoglyphs)
    threats += unicode_stego.detect(analysis.visible_text).threats
    return _build_result(threats, analysis.visible_text, timings, start, policy)


def _parse_html(html: str):
    from bs4 import BeautifulSoup

    try:
        return BeautifulSoup(html, "lxml")
    except Exception:
        return BeautifulSoup(html, "html.parser")


def _ms(start: float) -> int:
    """Return milliseconds elapsed since *start*."""
    return max(0, int((time.monotonic() - start) * 1000))


def _build_result(
    threats: list[Threat],
    sanitized: Optional[str],
    tier_timings: dict[str, int],
    start: float,
    policy: Optional[ScanPolicy],
    confidence: Optional[float] = None,
) -> ScanResult:
    """Assemble a ScanResult, letting the policy decide the action."""
    policy = policy or DEFAULT_POLICY
    return ScanResult(
        hidden_content_found=any(t.type not in _NOT_HIDDEN | _VISIBLE for t in threats),
        action=policy.decide(threats, sanitized),
        alert=any(t.alert and t.type not in _NOT_HIDDEN for t in threats),
        confidence=confidence if confidence is not None else _compute_confidence(threats),
        scan_time_ms=_ms(start),
        threats=threats,
        sanitized_content=sanitized,
        tier_timings=tier_timings,
    )


_NOT_HIDDEN = frozenset({ThreatType.FETCH_FAILURE.value, ThreatType.DOCUMENT_UNREADABLE.value})
_VISIBLE = frozenset({ThreatType.VISIBLE_PROMPT_INJECTION.value})


def _looks_like_html(text: str) -> bool:
    """Heuristic: does this string look like HTML?"""
    t = text.lstrip()[:200]
    return "<" in t and ">" in t and any(
        tag in t.lower() for tag in ("<html", "<body", "<div", "<p>", "<span", "<!doctype")
    )


def _compute_confidence(threats: list[Threat]) -> float:
    """Compute overall confidence score from detected threats.

    Higher severity and more threats → confidence in the UNSAFE verdict approaches 1.
    No threats → confidence in SAFE verdict is 1.0.
    """
    if not threats:
        return 1.0

    severity_weights = {"critical": 0.95, "high": 0.85, "medium": 0.65, "low": 0.45}

    # Use the max severity as the base, then boost slightly per additional threat
    max_weight = max(severity_weights.get(t.severity, 0.5) for t in threats)
    extra = min(0.05, (len(threats) - 1) * 0.01)
    return min(0.99, max_weight + extra)
