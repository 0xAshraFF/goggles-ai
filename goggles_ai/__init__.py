"""goggles-ai: an antivirus for AI agents' inputs.

Finds instructions hidden from people but readable by models (CSS-hidden text,
comments, attributes, invisible Unicode, image metadata, cloaking), strips them,
and alerts when they look like an attack on the agent.

    from goggles_ai import Guard, alerts

    guard = Guard(on_alert=alerts.console())
    safe_text = guard.read(page_html, source=url)
"""

from goggles_ai import alerts
from goggles_ai.alerts import Alert
from goggles_ai.guard import BlockedContent, Guard, to_text
from goggles_ai.models import DEFAULT_POLICY, ScanPolicy, ScanResult, Threat, ThreatType
from goggles_ai.scanner import scan, scan_file, scan_url

__version__ = "0.3.0"

__all__ = [
    "scan",
    "scan_url",
    "scan_file",
    "Guard",
    "BlockedContent",
    "to_text",
    "alerts",
    "Alert",
    "ScanResult",
    "ScanPolicy",
    "DEFAULT_POLICY",
    "Threat",
    "ThreatType",
]
