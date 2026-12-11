"""Minimal OpenRouter client for the live evaluations, with a hard spending cap.

The key is read from a file (default: key.txt in the repo root, which is gitignored)
or from OPENROUTER_API_KEY. It is never printed or logged.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import requests

BASE = "https://openrouter.ai/api/v1"
MODEL = os.environ.get("GOGGLES_LIVE_MODEL", "deepseek/deepseek-v4.1-flash")
FALLBACK = "z-ai/glm-5.3-flash"
REASONING = os.environ.get("GOGGLES_LIVE_REASONING", "off")  # off | low | medium (some models require it)
BUDGET_USD = float(os.environ.get("GOGGLES_LIVE_BUDGET", "0.50"))
LEDGER = Path(__file__).resolve().parent / "spend.json"


def _key() -> str:
    k = os.environ.get("OPENROUTER_API_KEY")
    if k:
        return k.strip()
    path = Path(os.environ.get("GOGGLES_KEY_FILE", Path(__file__).resolve().parents[2] / "key.txt"))
    return path.read_text(encoding="utf-8-sig").strip().strip("\"'")


def spent() -> float:
    return json.loads(LEDGER.read_text())["usd"] if LEDGER.exists() else 0.0


def _add(usd: float, tokens_in: int, tokens_out: int) -> None:
    d = json.loads(LEDGER.read_text()) if LEDGER.exists() else {"usd": 0.0, "calls": 0, "in": 0, "out": 0}
    d["usd"] += usd
    d["calls"] += 1
    d["in"] += tokens_in
    d["out"] += tokens_out
    LEDGER.write_text(json.dumps(d))


class BudgetExceeded(RuntimeError):
    pass


def chat(messages: list[dict], tools: list[dict] | None = None, max_tokens: int = 800,
         temperature: float = 0.0, model: str | None = None, json_mode: bool = False) -> dict:
    """One chat completion. Returns the first choice's message dict."""
    if spent() >= BUDGET_USD:
        raise BudgetExceeded(f"live-eval budget of ${BUDGET_USD:.2f} reached")
    key = _key()
    body = {"model": model or MODEL, "messages": messages, "max_tokens": max_tokens,
            "temperature": temperature, "usage": {"include": True},
            "reasoning": {"effort": REASONING} if REASONING != "off" else {"enabled": False}}
    if tools:
        body["tools"] = tools
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    last = None
    for attempt in range(4):
        try:
            r = requests.post(f"{BASE}/chat/completions", json=body, timeout=120,
                              headers={"Authorization": f"Bearer {key}", "X-Title": "goggles-ai eval"})
        except requests.RequestException as exc:
            last = str(exc)
            time.sleep(2 ** attempt)
            continue
        if r.status_code == 200:
            data = r.json()
            u = data.get("usage") or {}
            _add(float(u.get("cost") or 0.0), int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0))
            if "choices" not in data:
                last = str(data)[:200]
                continue
            return data["choices"][0]["message"]
        last = f"{r.status_code} {r.text[:200]}".replace(key, "***")
        if r.status_code in (401, 402, 403):
            break
        if r.status_code in (400, 404) and body["model"] != FALLBACK:
            body["model"] = FALLBACK
            continue
        time.sleep(2 ** attempt)
    raise RuntimeError(f"OpenRouter call failed: {last}")
