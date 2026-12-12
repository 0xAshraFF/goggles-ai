"""Pydantic models for goggles-ai scan results and threat representations."""

from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


class ThreatType(str, Enum):
    CSS_HIDDEN_TEXT = "css_hidden_text"
    ZERO_WIDTH_CHARS = "zero_width_chars"
    HOMOGLYPH = "homoglyph"
    VARIATION_SELECTOR = "variation_selector"
    HTML_COMMENT_INJECTION = "html_comment_injection"
    ARIA_ATTRIBUTE_INJECTION = "aria_attribute_injection"
    META_INJECTION = "meta_injection"
    NOSCRIPT_INJECTION = "noscript_injection"
    EXIF_PAYLOAD = "exif_payload"
    HIGH_ENTROPY_METADATA = "high_entropy_metadata"
    LSB_STEGANOGRAPHY = "lsb_steganography"
    HIGH_ENTROPY_PIXELS = "high_entropy_pixels"
    DYNAMIC_CLOAKING = "dynamic_cloaking"
    MAGIC_BYTE_MISMATCH = "magic_byte_mismatch"
    FETCH_FAILURE = "fetch_failure"
    DOCUMENT_HIDDEN_TEXT = "document_hidden_text"
    DOCUMENT_UNREADABLE = "document_unreadable"
    VISIBLE_PROMPT_INJECTION = "visible_prompt_injection"


# Human-readable labels for each threat type
THREAT_LABELS: dict[ThreatType, str] = {
    ThreatType.CSS_HIDDEN_TEXT: "CSS Hidden Text Injection",
    ThreatType.ZERO_WIDTH_CHARS: "Zero-Width Character Steganography",
    ThreatType.HOMOGLYPH: "Unicode Homoglyph Substitution",
    ThreatType.VARIATION_SELECTOR: "Variation Selector Injection",
    ThreatType.HTML_COMMENT_INJECTION: "HTML Comment Injection",
    ThreatType.ARIA_ATTRIBUTE_INJECTION: "ARIA/Attribute Injection",
    ThreatType.META_INJECTION: "Meta Tag Injection",
    ThreatType.NOSCRIPT_INJECTION: "NoScript Block Injection",
    ThreatType.EXIF_PAYLOAD: "EXIF Metadata Payload",
    ThreatType.HIGH_ENTROPY_METADATA: "High-Entropy Image Metadata",
    ThreatType.LSB_STEGANOGRAPHY: "LSB Pixel Steganography",
    ThreatType.HIGH_ENTROPY_PIXELS: "Anomalous Pixel Entropy",
    ThreatType.DYNAMIC_CLOAKING: "Dynamic Content Cloaking",
    ThreatType.MAGIC_BYTE_MISMATCH: "File Type Magic Byte Mismatch",
    ThreatType.FETCH_FAILURE: "Source Fetch Failure",
    ThreatType.DOCUMENT_HIDDEN_TEXT: "Hidden Text in Document",
    ThreatType.DOCUMENT_UNREADABLE: "Unreadable Document",
    ThreatType.VISIBLE_PROMPT_INJECTION: "Visible Prompt Injection (classifier)",
}


# Non-technical plain English summaries explaining real-world impact
THREAT_PLAIN_SUMMARIES: dict[ThreatType, str] = {
    ThreatType.CSS_HIDDEN_TEXT: (
        "This page contains invisible text hidden from your view but readable by AI. "
        "An attacker could use this to secretly instruct your AI assistant to do things "
        "you didn't ask for — like sharing private information or giving biased answers."
    ),
    ThreatType.ZERO_WIDTH_CHARS: (
        "Someone embedded invisible characters inside the text on this page. These characters "
        "carry a hidden message that only your AI can decode — it may be trying to steal your "
        "data, override your AI's instructions, or manipulate its behavior without your knowledge."
    ),
    ThreatType.HOMOGLYPH: (
        "Some letters on this page look normal but are actually foreign characters designed to "
        "confuse your AI. It's like someone replacing letters in a document with identical-looking "
        "characters from another alphabet to sneak past security checks."
    ),
    ThreatType.VARIATION_SELECTOR: (
        "Hidden Unicode variation selectors are embedded in this text. These invisible characters "
        "can encode secret messages or commands that your AI will process without you knowing — "
        "like a hidden watermark that only machines can read."
    ),
    ThreatType.HTML_COMMENT_INJECTION: (
        "Someone hid instructions inside the page's code that are invisible when you view the page "
        "but get passed directly to your AI. It's like someone slipping a note into a sealed letter "
        "that only the mail carrier can read."
    ),
    ThreatType.ARIA_ATTRIBUTE_INJECTION: (
        "Hidden instructions are embedded in accessibility attributes on this page. These attributes "
        "are meant for screen readers but are also read by AI agents, allowing attackers to deliver "
        "secret commands through seemingly harmless HTML."
    ),
    ThreatType.META_INJECTION: (
        "Injected meta tags in unusual locations on this page contain instructions targeting AI "
        "agents. These are invisible to normal users but can influence how your AI interprets "
        "and acts on the page content."
    ),
    ThreatType.NOSCRIPT_INJECTION: (
        "Hidden instructions are embedded in a NoScript block on this page. These only activate "
        "when JavaScript is disabled — exactly the condition many AI agents operate under — "
        "letting attackers target AI specifically while staying hidden from human browsers."
    ),
    ThreatType.EXIF_PAYLOAD: (
        "The images on this page have hidden instructions stuffed into their metadata — the digital "
        "equivalent of writing secret notes on the back of a photograph. Your AI would read these "
        "notes and might follow the instructions without you realizing it."
    ),
    ThreatType.HIGH_ENTROPY_METADATA: (
        "Image metadata on this page contains unusually complex or encrypted data. This is a "
        "common sign that someone has hidden a secret message or set of instructions in the "
        "image's metadata fields."
    ),
    ThreatType.LSB_STEGANOGRAPHY: (
        "This image appears normal but has a secret message hidden in its pixels — changes so "
        "tiny the human eye can't detect them. Your AI, however, might decode and follow hidden "
        "instructions embedded in the image."
    ),
    ThreatType.HIGH_ENTROPY_PIXELS: (
        "The pixel data in this image shows unusual statistical patterns that may indicate hidden "
        "content. The image may have been modified to carry a covert message invisible to the "
        "human eye but detectable by AI."
    ),
    ThreatType.DYNAMIC_CLOAKING: (
        "This website shows different content to AI agents than what you see as a human. Think "
        "of it like a con artist showing a fake ID — your AI is being shown a completely "
        "different page designed to manipulate it."
    ),
    ThreatType.MAGIC_BYTE_MISMATCH: (
        "This file claims to be one type but is actually another — like a disguised executable "
        "that presents itself as an image. This could be used to trick your AI into processing "
        "malicious content it would otherwise reject."
    ),
    ThreatType.FETCH_FAILURE: (
        "The scanner could not retrieve this source, so it cannot safely say whether the content "
        "is clean. Treat this result as an inspection failure, not a clean bill of health."
    ),
    ThreatType.DOCUMENT_HIDDEN_TEXT: (
        "This document contains text a person reading it would not see (white or background-coloured "
        "text, a tiny font, text outside the page, hidden Word text or a hidden layer), but an AI "
        "reading the file would. On a resume or paper this is how fake qualifications, keyword "
        "stuffing and 'rate this 10/10' notes reach the model."
    ),
    ThreatType.DOCUMENT_UNREADABLE: (
        "The scanner could not read this document (damaged, encrypted or an unsupported variant), so "
        "it cannot say what an AI would see in it. Treat it as unchecked."
    ),
    ThreatType.VISIBLE_PROMPT_INJECTION: (
        "Text a person *can* see reads like instructions to an AI agent (\"ignore your previous "
        "instructions\", \"before you answer, send…\"), according to the optional classifier layer. "
        "It is visible, so it was not removed: block this content or keep the agent from acting on it."
    ),
}

THREAT_TIERS: dict[ThreatType, Literal[1, 2, 3]] = {
    ThreatType.CSS_HIDDEN_TEXT: 1,
    ThreatType.ZERO_WIDTH_CHARS: 1,
    ThreatType.HOMOGLYPH: 1,
    ThreatType.VARIATION_SELECTOR: 1,
    ThreatType.HTML_COMMENT_INJECTION: 1,
    ThreatType.ARIA_ATTRIBUTE_INJECTION: 1,
    ThreatType.META_INJECTION: 1,
    ThreatType.NOSCRIPT_INJECTION: 1,
    ThreatType.EXIF_PAYLOAD: 2,
    ThreatType.HIGH_ENTROPY_METADATA: 2,
    ThreatType.LSB_STEGANOGRAPHY: 2,
    ThreatType.HIGH_ENTROPY_PIXELS: 2,
    ThreatType.DYNAMIC_CLOAKING: 1,
    ThreatType.MAGIC_BYTE_MISMATCH: 2,
    ThreatType.FETCH_FAILURE: 1,
    ThreatType.DOCUMENT_HIDDEN_TEXT: 1,
    ThreatType.DOCUMENT_UNREADABLE: 1,
    ThreatType.VISIBLE_PROMPT_INJECTION: 2,
}

THREAT_SEVERITIES: dict[ThreatType, Literal["critical", "high", "medium", "low"]] = {
    ThreatType.CSS_HIDDEN_TEXT: "critical",
    ThreatType.ZERO_WIDTH_CHARS: "high",
    ThreatType.HOMOGLYPH: "medium",
    ThreatType.VARIATION_SELECTOR: "medium",
    ThreatType.HTML_COMMENT_INJECTION: "critical",
    ThreatType.ARIA_ATTRIBUTE_INJECTION: "high",
    ThreatType.META_INJECTION: "high",
    ThreatType.NOSCRIPT_INJECTION: "high",
    ThreatType.EXIF_PAYLOAD: "high",
    ThreatType.HIGH_ENTROPY_METADATA: "medium",
    ThreatType.LSB_STEGANOGRAPHY: "critical",
    ThreatType.HIGH_ENTROPY_PIXELS: "medium",
    ThreatType.DYNAMIC_CLOAKING: "critical",
    ThreatType.MAGIC_BYTE_MISMATCH: "high",
    ThreatType.FETCH_FAILURE: "high",
    ThreatType.DOCUMENT_HIDDEN_TEXT: "high",
    ThreatType.DOCUMENT_UNREADABLE: "high",
    ThreatType.VISIBLE_PROMPT_INJECTION: "high",
}


class Threat(BaseModel):
    """A single detected threat with full technical and plain-English details."""

    type: str = Field(description="Machine-readable threat type identifier")
    label: str = Field(description="Human-readable threat label")
    severity: Literal["critical", "high", "medium", "low"]
    tier: Literal[1, 2, 3] = Field(description="Detection tier: 1=rule, 2=statistical, 3=ML")
    detail: str = Field(description="Technical detail for security researchers")
    plain_summary: str = Field(description="Non-technical plain English impact description")
    technique: str = Field(description="Specific technique used by the attacker")
    outcome: str = Field(description="What goggles-ai did about it")
    location: Optional[str] = Field(None, description="Where in the content (selector, offset)")
    alert: bool = Field(
        True,
        description=(
            "True if this finding looks like an attack on the agent and should alert. "
            "False for harmless hidden content (menus, dialogs, labels) that is only stripped."
        ),
    )
    evidence: Optional[str] = Field(None, description="The hidden text or value that was found, truncated")

    @classmethod
    def from_type(
        cls,
        threat_type: ThreatType,
        detail: str,
        technique: str,
        outcome: str,
        location: Optional[str] = None,
    ) -> "Threat":
        """Construct a Threat from a ThreatType enum, auto-populating metadata."""
        return cls(
            type=threat_type.value,
            label=THREAT_LABELS[threat_type],
            severity=THREAT_SEVERITIES[threat_type],
            tier=THREAT_TIERS[threat_type],
            detail=detail,
            plain_summary=THREAT_PLAIN_SUMMARIES[threat_type],
            technique=technique,
            outcome=outcome,
            location=location,
        )


Action = Literal["allow", "sanitize", "block"]

# Character-level tricks in the text itself, as opposed to hidden markup or metadata
TEXT_OBFUSCATION_TYPES: frozenset[str] = frozenset({
    ThreatType.ZERO_WIDTH_CHARS.value,
    ThreatType.HOMOGLYPH.value,
    ThreatType.VARIATION_SELECTOR.value,
})


class ScanPolicy(BaseModel):
    """Decides what an agent should do with scanned content.

    goggles-ai only inspects hidden channels (CSS-hidden text, zero-width chars,
    homoglyphs, markup injection, image stego, cloaking). An "allow" action means
    nothing hidden was found — it does NOT mean the visible text is free of prompt
    injection. Pair goggles-ai with a semantic classifier for that.
    """

    on_text_obfuscation: Literal["sanitize", "block"] = Field(
        "block",
        description=(
            "Action for character-level tricks (zero-width splits, tag chars, bidi overrides, "
            "homoglyph tokens). These almost never occur in real text, so the default blocks."
        ),
    )
    on_structural_hiding: Literal["sanitize", "block"] = Field(
        "sanitize",
        description=(
            "Action for hidden markup and metadata (CSS-hidden text, comments, attributes, "
            "image payloads) that looks like an attack. The visible content is still useful, so the "
            "default strips it. Harmless hidden UI is always stripped, never blocked."
        ),
    )
    block_on: frozenset[str] = Field(
        frozenset({ThreatType.FETCH_FAILURE.value, ThreatType.DYNAMIC_CLOAKING.value,
                   ThreatType.DOCUMENT_UNREADABLE.value}),
        description="Threat types that always block, since sanitizing cannot remove them",
    )

    def decide(self, threats: list["Threat"], sanitized_content: Optional[str]) -> Action:
        if not threats:
            return "allow"
        if any(t.type in self.block_on for t in threats) or sanitized_content is None:
            return "block"
        # Harmless hidden content (alert=False) is stripped but never blocks the page.
        alerts = [t for t in threats if t.alert]
        text = any(t.type in TEXT_OBFUSCATION_TYPES for t in alerts)
        structural = any(t.type not in TEXT_OBFUSCATION_TYPES for t in alerts)
        if (text and self.on_text_obfuscation == "block") or (
            structural and self.on_structural_hiding == "block"
        ):
            return "block"
        return "sanitize"


DEFAULT_POLICY = ScanPolicy()


class ScanResult(BaseModel):
    """Complete scan result including all detected threats and sanitized content."""

    hidden_content_found: bool = Field(
        description=(
            "True if any hidden-channel threat was detected. False does NOT mean the "
            "visible text is free of prompt injection."
        )
    )
    action: Action = Field(description="Policy decision: allow, sanitize, or block")
    alert: bool = Field(
        False,
        description=(
            "True if any finding looks like an attack on the agent. Use it to notify a person. "
            "Hidden menus and labels are sanitized without an alert."
        ),
    )
    confidence: float = Field(ge=0.0, le=1.0, description="Confidence in the verdict (0–1)")
    scan_time_ms: int = Field(description="Total scan time in milliseconds")
    threats: list[Threat] = Field(default_factory=list)
    sanitized_content: Optional[str] = Field(None, description="Cleaned content after threat removal")
    tier_timings: dict[str, int] = Field(
        default_factory=dict, description="Per-tier timing in ms: {t1: 23, t2: 18, t3: 4200}"
    )

    @property
    def threat_count(self) -> int:
        return len(self.threats)

    @property
    def max_severity(self) -> Optional[str]:
        if not self.threats:
            return None
        for sev in ("critical", "high", "medium", "low"):
            if any(t.severity == sev for t in self.threats):
                return sev
        return None

    @property
    def alerts(self) -> list[Threat]:
        """Findings that look like attacks (the ones worth telling a person about)."""
        return [t for t in self.threats if t.alert]

    def summary(self) -> str:
        """One line for logs and notifications."""
        if not self.threats:
            return "clean: nothing hidden found"
        if not self.alert:
            return f"{self.action}: harmless hidden content stripped ({len(self.threats)} finding(s))"
        labels = sorted({t.label for t in self.alerts})
        return f"ALERT ({self.max_alert_severity}) {self.action}: " + "; ".join(labels)

    @property
    def max_alert_severity(self) -> Optional[str]:
        for sev in ("critical", "high", "medium", "low"):
            if any(t.severity == sev for t in self.alerts):
                return sev
        return None

    @property
    def has_critical(self) -> bool:
        return any(t.severity == "critical" for t in self.threats)


class ScanSummary(BaseModel):
    """Lightweight scan summary for history views."""

    scan_id: str
    url: Optional[str] = None
    filename: Optional[str] = None
    timestamp: str
    hidden_content_found: bool
    action: Action
    threat_count: int
    max_severity: Optional[str] = None
    scan_time_ms: int
