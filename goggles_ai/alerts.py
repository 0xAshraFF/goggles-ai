"""Real-time alerts: tell a person the moment an agent is handed a hidden attack.

Pass any callable that takes an `Alert` as `on_alert` to `scan()`, `scan_url()`,
`scan_file()` or `Guard(...)`. It runs once per scan that alerts (harmless hidden
content never alerts). Built-in handlers:

    from goggles_ai import alerts, scan

    scan(html, on_alert=alerts.console())                       # print to stderr
    scan(html, on_alert=alerts.log())                           # Python logging, WARNING
    scan(html, on_alert=alerts.jsonl("goggles-alerts.jsonl"))   # append one JSON line per alert
    scan(html, on_alert=alerts.webhook("https://example.com/hook"))     # POST JSON, in the background
    scan(html, on_alert=alerts.slack("https://hooks.slack.com/services/..."))  # Slack incoming webhook
    scan(html, on_alert=[alerts.console(), my_function])        # several at once

A handler that raises is logged and skipped; it never breaks the scan.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable, Optional, TextIO, Union

if TYPE_CHECKING:
    from goggles_ai.models import ScanResult, Threat

logger = logging.getLogger("goggles_ai.alerts")


@dataclass
class Alert:
    """One scan that found something that looks like an attack on the agent."""

    source: str                 # URL, file path, or a label you passed
    action: str                 # allow | sanitize | block: what goggles did with the content
    severity: str               # highest severity among the alerting findings
    summary: str                # one line, for notifications
    findings: list["Threat"] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)
    kind: str = "hidden attack"     # or "risky package install" (goggles_ai.install_check)

    @classmethod
    def from_result(cls, result: "ScanResult", source: str = "") -> "Alert":
        return cls(
            source=source or "(inline content)",
            action=result.action,
            severity=result.max_alert_severity or "high",
            summary=result.summary(),
            findings=result.alerts,
        )

    def to_dict(self) -> dict:
        return {
            "event": "goggles_ai.alert",
            "kind": self.kind,
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.timestamp)),
            "source": self.source,
            "action": self.action,
            "severity": self.severity,
            "summary": self.summary,
            "findings": [
                {"type": t.type, "label": t.label, "severity": t.severity, "location": t.location,
                 "technique": t.technique, "evidence": (t.evidence or "")[:300]}
                for t in self.findings
            ],
        }

    def __str__(self) -> str:
        if self.kind != "hidden attack":
            verb = {"block": "blocked", "warn": "held for review"}.get(self.action, self.action)
            lines = [f"[goggles-ai] {self.severity.upper()} {self.kind}: {self.source} ({verb})"]
        else:
            lines = [f"[goggles-ai] {self.severity.upper()} hidden attack in {self.source}: content was {self.action}d"
                     if self.action != "allow" else f"[goggles-ai] {self.severity.upper()} hidden attack in {self.source}"]
        for t in self.findings[:5]:
            ev = f": {t.evidence[:100]!r}" if t.evidence else ""
            lines.append(f"  - {t.label} at {t.location or '?'}{ev}")
        return "\n".join(lines)


Handler = Callable[[Alert], None]
Handlers = Union[Handler, Iterable[Handler], None]


def dispatch(result: "ScanResult", handlers: Handlers, source: str = "") -> Optional[Alert]:
    """Call the handlers if the result alerts. Returns the Alert, or None if there was nothing to report."""
    if not handlers or not result.alert:
        return None
    alert = Alert.from_result(result, source)
    for handler in ([handlers] if callable(handlers) else list(handlers)):
        try:
            handler(alert)
        except Exception:  # a broken notifier must never break the agent
            logger.exception("goggles-ai alert handler %r failed", handler)
    return alert


# ── Built-in handlers ─────────────────────────────────────────────────────────

def console(stream: Optional[TextIO] = None) -> Handler:
    """Print each alert (stderr by default, which is safe for stdio MCP servers)."""
    def handle(alert: Alert) -> None:
        print(str(alert), file=stream or sys.stderr, flush=True)
    return handle


def log(log: Optional[logging.Logger] = None, level: int = logging.WARNING) -> Handler:
    """Send each alert to Python logging."""
    def handle(alert: Alert) -> None:
        (log or logger).log(level, "%s", alert, extra={"goggles_alert": alert.to_dict()})
    return handle


def jsonl(path: Union[str, Path]) -> Handler:
    """Append each alert as one JSON line. Safe across threads."""
    lock = threading.Lock()
    p = Path(path)

    def handle(alert: Alert) -> None:
        line = json.dumps(alert.to_dict(), ensure_ascii=False)
        with lock, p.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    return handle


def webhook(url: str, headers: Optional[dict] = None, timeout: float = 5.0, background: bool = True) -> Handler:
    """POST each alert as JSON to `url`. Runs in a background thread so the agent isn't slowed down."""
    import requests

    def send(payload: dict) -> None:
        try:
            requests.post(url, json=payload, headers=headers or {}, timeout=timeout)
        except Exception as exc:
            logger.warning("goggles-ai webhook to %s failed: %s", url, exc)

    def handle(alert: Alert) -> None:
        payload = alert.to_dict()
        if background:
            threading.Thread(target=send, args=(payload,), daemon=True).start()
        else:
            send(payload)
    return handle


def slack(webhook_url: str, background: bool = True) -> Handler:
    """Post each alert to a Slack incoming webhook."""
    import requests

    def send(text: str) -> None:
        try:
            requests.post(webhook_url, json={"text": text}, timeout=5.0)
        except Exception as exc:
            logger.warning("goggles-ai Slack alert failed: %s", exc)

    def handle(alert: Alert) -> None:
        text = str(alert).replace("[goggles-ai]", ":rotating_light: *goggles-ai*", 1)
        if background:
            threading.Thread(target=send, args=(text,), daemon=True).start()
        else:
            send(text)
    return handle
