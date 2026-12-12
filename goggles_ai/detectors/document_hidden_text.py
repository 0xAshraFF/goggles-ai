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

The sanitized output of a document scan is its *visible* text, as plain text.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from goggles_ai.detectors import intent
from goggles_ai.models import Threat, ThreatType

MIN_ALERT_WORDS = 3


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
    for h in analysis.hidden:
        if not h.alert:
            info.append(h)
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
