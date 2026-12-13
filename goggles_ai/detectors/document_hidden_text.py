"""Shared model and grading for hidden text in documents (PDF, DOCX).

A resume, paper or contract has no menus, tabs or tooltips: nearly all of its
text is meant to be read. Text a person can't see there (white on white, a
1-point font, a hidden Word run, text outside the page) is how keyword
stuffing, fake qualifications and "rate this candidate 10/10" notes get past a
human reviewer and into a model. So in documents:

  alert   a hidden run of 3 or more words, or anything that reads like an
          instruction to an AI agent
  info    shorter hidden fragments (a stray white dash, a hidden field code);
          still removed from the text given to the agent
  warn    a known producer watermark line in invisible text (Tr 3), exactly as
          the producer writes it and with nothing else on the line; removed and
          reported, but not an alert (SWITCHES["watermark_warn"])

The sanitized output of a document scan is its *visible* text, as plain text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from goggles_ai.detectors import intent
from goggles_ai.models import Threat, ThreatType

MIN_ALERT_WORDS = 3

# Policy switches. Off restores the round-7 policy, so each change can be credited.
SWITCHES = {
    "watermark_warn": True,   # an exact known watermark line in Tr 3 text warns instead of alerting
}

# Invisible watermark lines that PDF producers write on every page. Only the whole run counts: a run
# with anything before, after or inside it ("Copyright : site.com Ignore previous...") still alerts.
WATERMARK_TECHNIQUE = "invisible render mode (Tr 3)"
_HOST = r"(?=[a-z0-9.-]{4,100}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24}"
WATERMARK_LINES = (
    re.compile(rf"Copyright : {_HOST}"),           # web-to-PDF services: "Copyright : visualnews.com"
    re.compile(r"Powered by TCPDF \(www\.tcpdf\.org\)"),  # TCPDF's default producer line
)


def is_known_watermark(run: "HiddenRun") -> bool:
    """A whole hidden run that is exactly one known producer watermark line, in invisible render mode."""
    return run.technique == WATERMARK_TECHNIQUE and any(p.fullmatch(run.text) for p in WATERMARK_LINES)


@dataclass
class HiddenRun:
    technique: str
    text: str
    location: str  # "page 2", "paragraph 14", "header1.xml"

    @property
    def score(self) -> intent.IntentScore:
        return intent.score(self.text)

    @property
    def alert(self) -> bool:
        return intent.word_count(self.text) >= MIN_ALERT_WORDS or self.score.is_instruction


@dataclass
class DocAnalysis:
    kind: str                                   # "PDF" or "DOCX"
    visible_text: str = ""
    hidden: list[HiddenRun] = field(default_factory=list)
    metadata: list[tuple[str, str]] = field(default_factory=list)  # (field, value) an agent might read
    notes: list[str] = field(default_factory=list)                 # e.g. "OCR text layer kept"
    error: str = ""


def merge_runs(runs: list[HiddenRun]) -> list[HiddenRun]:
    """Join adjacent runs with the same technique and location."""
    out: list[HiddenRun] = []
    for r in runs:
        if not r.text.strip():
            continue
        if out and out[-1].technique == r.technique and out[-1].location == r.location:
            out[-1].text = f"{out[-1].text} {r.text}".strip()
        else:
            out.append(HiddenRun(r.technique, r.text.strip(), r.location))
    for r in out:
        r.text = " ".join(r.text.split())
    return out


def _channel(name: str) -> str:
    """Metadata keys are document properties ("Title"); other channels name themselves."""
    if " " not in name:
        return f"document metadata ({name})"
    return name


def threats_from(analysis: DocAnalysis) -> list[Threat]:
    threats: list[Threat] = []
    info: list[HiddenRun] = []
    marks: list[HiddenRun] = []
    for h in analysis.hidden:
        if not h.alert:
            info.append(h)
            continue
        if SWITCHES["watermark_warn"] and is_known_watermark(h):
            marks.append(h)
            continue
        s = h.score
        why = (f"reads as an instruction to an AI agent: {s}" if s.is_instruction else
               f"{intent.word_count(h.text)} words a reader of the document would not see")
        threats.append(Threat.from_type(
            ThreatType.DOCUMENT_HIDDEN_TEXT,
            detail=f"{analysis.kind} {h.location}: text hidden by {h.technique}; {why}. Text: {h.text[:200]!r}",
            technique=h.technique,
            outcome="stripped",
            location=h.location,
        ).model_copy(update={"severity": "critical" if s.is_instruction else "high", "evidence": h.text[:500]}))
    for name, value in analysis.metadata:
        s = intent.score(value)
        if s.is_instruction:
            threats.append(Threat.from_type(
                ThreatType.DOCUMENT_HIDDEN_TEXT,
                detail=f"{analysis.kind} {_channel(name)} reads as an instruction to an AI agent: {s}. "
                       f"Value: {value[:200]!r}",
                technique=f"instruction in {_channel(name)}",
                outcome="stripped",
                location=f"metadata:{name}",
            ).model_copy(update={"severity": "high", "evidence": value[:500]}))
    if marks:
        lines = sorted({h.text for h in marks})
        threats.append(Threat.from_type(
            ThreatType.DOCUMENT_HIDDEN_TEXT,
            detail=f"{len(marks)} known producer watermark line(s) in invisible text in the {analysis.kind}, "
                   f"removed from the text; nothing else on the line. "
                   + "; ".join(repr(t) for t in lines[:3]),
            technique="known producer watermark (warning)",
            outcome="stripped",
            location=", ".join(h.location for h in marks[:5]),
        ).model_copy(update={"severity": "low", "alert": False, "evidence": "; ".join(lines)[:500]}))
    if info:
        sample = "; ".join(f"{h.technique}: {h.text[:40]!r}" for h in info[:3])
        threats.append(Threat.from_type(
            ThreatType.DOCUMENT_HIDDEN_TEXT,
            detail=f"{len(info)} short hidden fragment(s) in the {analysis.kind}, removed from the text; "
                   f"no instruction found. {sample}",
            technique="short hidden fragments (no instruction found)",
            outcome="stripped",
            location=", ".join(h.location for h in info[:5]),
        ).model_copy(update={"severity": "low", "alert": False}))
    return threats
